-- SPDX-License-Identifier: GPL-2.0-or-later
-- Never return a node, endpoint, credential, or the full UCI section to RPC.
local M = {}
local DIRECT_IP_FILE = "/usr/share/passwall2/direct_ip"
local DIRECT_DNS_CONF = "/tmp/etc/passwall2/acl/dns_acl_default_direct.conf"

local function lines(text)
    local result = {}
    for line in (text or ""):gmatch("[^\r\n]+") do
        line = line:gsub("#.*", ""):match("^%s*(.-)%s*$")
        if line ~= "" then result[#result+1] = line end
    end
    return result
end

local function read_direct_ip_file(path)
    local f = io.open(path or DIRECT_IP_FILE, "r")
    if not f then return {} end
    local text = f:read("*a")
    f:close()
    return lines(text)
end

local function is_numeric_ip(s)
    if not s or s == "" or s == "0.0.0.0" or s == "::" then return false end
    local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if a then
        return tonumber(a) <= 255 and tonumber(b) <= 255 and tonumber(c) <= 255 and tonumber(d) <= 255
    end
    return s:find(":", 1, true) ~= nil and s:match("^[%x:]+$") ~= nil
end

local function read_nft_set_elements(set_name)
    local out = {}
    if not set_name or not set_name:match("^[A-Za-z0-9_]+$") then return out end
    local h = io.popen("nft list set inet passwall2 " .. set_name .. " 2>/dev/null")
    if not h then return out end
    local txt = h:read("*a") or ""
    h:close()
    local elem = txt:match("elements%s*=%s*{([^}]*)}")
    if not elem then return out end
    for entry in elem:gmatch("[^,]+") do
        local token = entry:match("^%s*([0-9A-Fa-f.:/]+)")
        if token then
            local ip = token:gsub("/.*$", "")
            if is_numeric_ip(ip) then
                out[#out+1] = token
            end
        end
    end
    return out
end

local function read_direct_dns_endpoints(path)
    local eps = {}
    local f = io.open(path or DIRECT_DNS_CONF, "r")
    if not f then return eps end
    local txt = f:read("*a") or ""
    f:close()
    for line in txt:gmatch("[^\r\n]+") do
        local ip, port = line:match("^server=([^/#]+)#(%d+)$")
        if ip and port and is_numeric_ip(ip) then
            local p = tonumber(port)
            if p and p >= 1 and p <= 65535 then
                eps[#eps+1] = "udp," .. ip .. "," .. tostring(math.floor(p))
                eps[#eps+1] = "tcp," .. ip .. "," .. tostring(math.floor(p))
            end
        end
    end
    return eps
end

function M.read(u, direct_ip_path)
    local config = "passwall2"
    local id = u:get(config, "@global[0]", "node")
    local node = id and u:get_all(config, id)
    local direct_ips = read_direct_ip_file(direct_ip_path)
    local result = {
        rules = {},
        active = false,
        shunt_id = id,
        shunt_name = "",
        direct_ip_count = #direct_ips,
        direct_ips = direct_ips,
        auto_endpoints_count = 0,
        hostname_nodes = 0,
    }

    -- Count numeric vs hostname nodes (counts only, never addresses/credentials)
    u:foreach(config, "nodes", function(n)
        local p = (n.protocol or ""):lower()
        if p == "" or p:sub(1, 1) == "_" then return end
        local addr = (n.address or ""):gsub("^%[", ""):gsub("%]$", "")
        if addr ~= "" then
            if is_numeric_ip(addr) then
                result.auto_endpoints_count = result.auto_endpoints_count + 1
            else
                result.hostname_nodes = result.hostname_nodes + 1
            end
        end
    end)

    if not node or node[".type"] ~= "nodes" or node.protocol ~= "_shunt" then
        return result
    end

    result.active = true
    result.shunt_name = node.remarks or id

    local function target(value)
        if value == "_direct" then return "Direct" end
        if value == "_blackhole" then return "Block" end
        if value and u:get(config, value) == "nodes" then return "Proxy" end
        return "Unknown"
    end

    result.default = target(node.default_node or "_direct")
    if node.default_fallback and node.default_fallback ~= "" then
        result.default_fallback = target(node.default_fallback)
    end

    local active_group = (node.shunt_group or ""):lower()
    u:foreach(config, "shunt_rules", function(r)
        local key = r[".name"]
        if (r.group or ""):lower() ~= active_group or not r.remarks or not node[key] or node[key] == "" then return end
        local inherited = node[key] == "_default"
        local restricted = r.invert == "1"
        for _, name in ipairs({"protocol", "inbound", "source", "sourcePort", "port"}) do
            if r[name] and r[name] ~= "" then restricted = true end
        end
        local network = r.network or "tcp,udp"
        if network ~= "tcp" and network ~= "udp" and network ~= "tcp,udp" then restricted = true end
        local fb_val = node[key .. "_fallback"]
        local fb_action = nil
        if not inherited and fb_val and fb_val ~= "" then
            fb_action = target(fb_val)
        end
        result.rules[#result.rules+1] = {
            id = key,
            label = r.remarks,
            action = inherited and result.default or target(node[key]),
            inherited = inherited,
            fallback = fb_action,
            domains = lines(r.domain_list),
            ips = lines(r.ip_list),
            restricted = restricted,
            network = network,
            inverted = r.invert == "1",
        }
    end)
    return result
end

-- Return a sanitized summary safe for LuCI HTTP JSON responses (no IP lists or secrets)
function M.summary(u, direct_ip_path)
    local pol = M.read(u, direct_ip_path)
    local direct_rules = {}
    local proxy_direct_fallback = {}
    for _, r in ipairs(pol.rules) do
        if r.action == "Direct" and not r.restricted then
            direct_rules[#direct_rules+1] = r.label
        end
        if r.action == "Proxy" and r.fallback == "Direct" then
            proxy_direct_fallback[#proxy_direct_fallback+1] = r.label
        end
    end
    return {
        active = pol.active,
        shunt_name = pol.shunt_name,
        default = pol.default,
        default_fallback = pol.default_fallback,
        rule_count = #pol.rules,
        direct_rules = direct_rules,
        direct_ip_count = pol.direct_ip_count,
        auto_endpoints_count = pol.auto_endpoints_count,
        hostname_nodes = pol.hostname_nodes,
        proxy_direct_fallback = proxy_direct_fallback,
    }
end

local function address(s, min_v4_prefix, min_v6_prefix)
    local ip, prefix = s:match("^([^/]+)/(%d+)$")
    if not ip then ip = s end
    local family
    if ip:match("^%d+%.%d+%.%d+%.%d+$") then
        for part in ip:gmatch("%d+") do assert(tonumber(part) <= 255) end
        family = 4
    else
        assert(ip:find(":", 1, true) and ip:match("^[%x:.]+$"))
        family = 6
    end
    local bits = family == 4 and 32 or 128
    prefix = tonumber(prefix) or bits
    local min_prefix = family == 4 and (min_v4_prefix or 8) or (min_v6_prefix or 16)
    assert(prefix >= min_prefix and prefix <= bits)
    return family, ip .. "/" .. prefix
end

-- Preserve the relative order of all address matches:
-- 1. Active PassWall2 shunt rules (Proxy/Block exceptions stay above Direct)
--    (For Direct rules, also import PassWall2's live psw2_<shunt>_<rule> set elements if present)
-- 2. PassWall2 Direct IP List (/usr/share/passwall2/direct_ip)
function M.compile(policy, dir, extract, extra_set_fn)
    local plan = assert(io.open(dir .. "/plan", "w"))
    local total = 0
    local idx = 0

    local function emit_entries(entries, verdict, network, min_v4_prefix, min_v6_prefix)
        if #entries == 0 then return end
        idx = idx + 1
        assert(idx <= 256)
        local files = {}
        local counts = { [4] = 0, [6] = 0 }
        for _, f in ipairs({4, 6}) do
            files[f] = assert(io.open(dir .. "/set" .. idx .. "_" .. f, "w"))
        end
        local function add(s)
            local family, cidr = address(s, min_v4_prefix, min_v6_prefix)
            total = total + 1
            assert(total <= 100000)
            counts[family] = counts[family] + 1
            assert(files[family]:write(cidr, "\n"))
        end
        for _, value in ipairs(entries) do
            local code = value:lower():match("^geoip:([a-z0-9_%-]+)$")
            if code then
                local before = total
                extract(code, add)
                assert(total > before)
            else
                add(value)
            end
        end
        for _, file in pairs(files) do assert(file:close()) end
        if counts[4] > 0 or counts[6] > 0 then
            assert(plan:write(idx, " ", verdict, " ", network, "\n"))
        end
    end

    for _, rule in ipairs(policy.rules) do
        local direct = rule.action == "Direct"
        if rule.inverted and not direct then error("inverted exclusion") end
        local entries = {}
        for _, v in ipairs(rule.ips) do entries[#entries+1] = v end
        -- For Direct rules in Smart mode, also pull PassWall2's live resolved IPs for domain-only rules
        if direct and not rule.restricted and extra_set_fn and policy.shunt_id and rule.id then
            local live_ips = extra_set_fn(policy.shunt_id, rule.id)
            for _, v in ipairs(live_ips or {}) do entries[#entries+1] = v end
        end
        if #entries > 0 and not (direct and rule.restricted) then
            local net = rule.network == "tcp,udp" and "all" or rule.network
            if rule.restricted then net = "all" end
            emit_entries(entries, direct and "accept" or "drop", net, 8, 16)
        end
    end

    -- Include PassWall2's own Direct IP List (e.g. RFC1918, 224.0.0.0/4, fc00::/7, fe80::/10, ff00::/8)
    if policy.direct_ips and #policy.direct_ips > 0 then
        emit_entries(policy.direct_ips, "accept", "all", 4, 4)
    end

    assert(plan:close())
end

-- Extract only strictly numeric server IP/port endpoints from PassWall2 nodes.
-- Never performs DNS lookups and never exposes credentials or labels.
function M.collect_node_endpoints(u)
    local result = {}
    local seen = {}
    local function add(proto, ip, port)
        local p = tonumber(port)
        if not p or p < 1 or p > 65535 or not is_numeric_ip(ip) then return end
        local entry = proto .. "," .. ip .. "," .. tostring(math.floor(p))
        if not seen[entry] then
            seen[entry] = true
            result[#result + 1] = entry
        end
    end
    u:foreach("passwall2", "nodes", function(n)
        local p = (n.protocol or ""):lower()
        if p == "" or p:sub(1, 1) == "_" then return end
        local addr = (n.address or ""):gsub("^%[", ""):gsub("%]$", "")
        local port = n.port
        if not is_numeric_ip(addr) or not port then return end
        if p == "hysteria" or p == "hysteria2" or p == "tuic" or p == "wireguard" or p == "masque" then
            add("udp", addr, port)
        elseif p == "shadowsocks" or p == "shadowsocksr" or p == "socks" or p == "vless" or p == "vmess" or p == "trojan" then
            add("tcp", addr, port)
            add("udp", addr, port)
        else
            add("tcp", addr, port)
        end
    end)
    return result
end

-- Write Smart-mode PassWall2 runtime allowlists (router-local egress ONLY):
-- - vps4 / vps6: PassWall2's live psw2_vps / psw2_vps6 resolved node server IPs
-- - vps_ports_tcp / vps_ports_udp: exact ports of configured PassWall2 nodes
-- - smart_dns endpoints: exact PassWall2 direct upstream DNS server IP:53
function M.write_smart_runtime(u, dir)
    assert(dir:match("^/tmp/[%w%._/%-]+$"))
    local tcp_ports, udp_ports = {}, {}
    u:foreach("passwall2", "nodes", function(n)
        local p = (n.protocol or ""):lower()
        if p == "" or p:sub(1, 1) == "_" then return end
        local port = tonumber(n.port)
        if not port or port < 1 or port > 65535 then return end
        port = math.floor(port)
        if p == "hysteria" or p == "hysteria2" or p == "tuic" or p == "wireguard" or p == "masque" then
            udp_ports[port] = true
        elseif p == "shadowsocks" or p == "shadowsocksr" or p == "socks" or p == "vless" or p == "vmess" or p == "trojan" then
            tcp_ports[port] = true
            udp_ports[port] = true
        else
            tcp_ports[port] = true
        end
    end)
    local function write_list(path, items)
        local f = assert(io.open(path, "w"))
        for _, v in ipairs(items) do f:write(tostring(v), "\n") end
        f:close()
    end
    local function sorted_keys(tbl)
        local arr = {}
        for k in pairs(tbl) do arr[#arr+1] = k end
        table.sort(arr)
        return arr
    end
    write_list(dir .. "/vps4", read_nft_set_elements("psw2_vps"))
    write_list(dir .. "/vps6", read_nft_set_elements("psw2_vps6"))
    write_list(dir .. "/vps_ports_tcp", sorted_keys(tcp_ports))
    write_list(dir .. "/vps_ports_udp", sorted_keys(udp_ports))
    write_list(dir .. "/smart_dns", read_direct_dns_endpoints())
end

function M.generate(u, dir)
    local base = u:get("passwall2", "@global_rules[0]", "v2ray_location_asset") or "/usr/share/v2ray/"
    assert(base:match("^/[%w%._/%-]+$") and dir:match("^/tmp/[%w%._/%-]+$"))
    local geo = base:gsub("/+$", "") .. "/geoip.dat"
    local function extra_sets(shunt_id, rule_id)
        local out = {}
        for _, suffix in ipairs({"", "6"}) do
            local sname = "psw2_" .. shunt_id .. "_" .. rule_id .. suffix
            local elems = read_nft_set_elements(sname)
            for _, e in ipairs(elems) do out[#out+1] = e end
        end
        return out
    end
    M.compile(M.read(u), dir, function(code, add)
        for _, flag in ipairs({"-ipv6=false", "-ipv4=false"}) do
            local file = dir .. "/geo"
            assert(io.open(file, "w")):close()
            local rc = os.execute("geoview -type geoip -action extract -input " .. geo ..
                " -list " .. code .. " " .. flag .. " -lowmem=true -output " .. file .. " >/dev/null 2>&1")
            assert(rc == 0 or rc == true)
            for line in io.lines(file) do if line ~= "" then add(line) end end
        end
    end, extra_sets)
    M.write_smart_runtime(u, dir)
end
return M
