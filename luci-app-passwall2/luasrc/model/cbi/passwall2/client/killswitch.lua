local api = require "luci.passwall2.api"
api.set_default_cbi()

local sys = api.sys

m = Map()
m.title = translate("Kill Switch")
m.description = translate("Built-in dual-stack nftables egress guard synced automatically with PassWall2 rules, Direct IP List, LAN interface, and node endpoints.")

-- Ensure @global_killswitch[0] exists inside /etc/config/passwall2
local ks_section = nil
m:foreach("global_killswitch", function(sec)
	if not ks_section then ks_section = sec[".name"] end
end)
if not ks_section then
	ks_section = m.uci:add(m.config, "global_killswitch")
	m.uci:set(m.config, ks_section, "mode", "off")
	m.uci:set(m.config, ks_section, "auto_node_endpoints", "1")
	m.uci:commit(m.config)
end

m.skip_pw2_restart = true
m.on_after_commit = function(self)
	sys.call("/etc/init.d/passwall2-killswitch reload >/dev/null 2>&1 &")
end

local function validate_dynlist(value, check_item)
	if value == nil or value == "" then
		return value
	end
	local is_tbl = (type(value) == "table")
	local items = is_tbl and value or { value }
	local out = {}
	for _, item in ipairs(items) do
		if type(item) == "string" and item ~= "" then
			local trimmed = item:match("^%s*(.-)%s*$")
			if trimmed ~= "" then
				local ok, err = check_item(trimmed)
				if not ok then
					return nil, err
				end
				out[#out + 1] = ok
			end
		end
	end
	if is_tbl then
		return out
	end
	return out[1] or ""
end

local function check_iface(value)
	if value ~= "lo" and value:match("^[A-Za-z0-9_.:-]+$") and #value <= 15 then
		return value
	end
	return nil, translate("Invalid interface name")
end

local function check_endpoint(value)
	local proto, ip, port = value:match("^(%l+),([0-9A-Fa-f:.]+),(%d+)$")
	if proto ~= "tcp" and proto ~= "udp" then
		return nil, translate("Expected tcp or udp, numeric IP, and port")
	end
	local pnum = tonumber(port)
	if not pnum or pnum < 1 or pnum > 65535 or ip == "0.0.0.0" or ip == "::" then
		return nil, translate("Expected tcp or udp, numeric IP, and port")
	end
	if not ip:find(":", 1, true) then
		local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
		if not a or tonumber(a) > 255 or tonumber(b) > 255 or tonumber(c) > 255 or tonumber(d) > 255 then
			return nil, translate("Expected tcp or udp, numeric IP, and port")
		end
	end
	return value
end

s = m:section(NamedSection, ks_section, "global_killswitch", translate("Protection"))

o = s:option(DummyValue, "_status", translate("Runtime status"))
o.rawhtml = true
o.cfgvalue = function()
	return '<span id="_pw2ks_status">' .. translate("Checking firewall...") .. '</span>'
end

o = s:option(ListValue, "mode", translate("Mode"))
o:value("off", translate("Disabled"))
o:value("smart", translate("Smart (Follow PassWall2)"))
o:value("strict", translate("Strict (Proxy Only)"))
o.default = "off"
o.rmempty = false
o.description = translate("Smart automatically follows PassWall2's active shunt rules, Direct IP List, LAN interface, and node endpoints. Strict blocks all direct Internet destinations except proxy endpoints.")

o = s:option(DummyValue, "_summary", translate("Synced PassWall2 Policy"))
o:depends("mode", "smart")
o.rawhtml = true
o.cfgvalue = function()
	return '<div id="_pw2ks_summary">' .. translate("Reading PassWall2 settings...") .. '</div>'
end

o = s:option(Flag, "auto_node_endpoints", translate("Auto-allow numeric PassWall2 node endpoints"))
o.default = "1"
o.rmempty = false
o.description = translate("Automatically permits numeric IP/port addresses from your PassWall2 nodes without DNS lookups.")

o = s:option(DynamicList, "endpoint", translate("Additional proxy transport endpoints"))
o.placeholder = "tcp,203.0.113.10,443"
o.description = translate("Optional. One protocol,numeric-IP,port per entry for hostname-based nodes or extra destinations.")
o.validate = function(self, value)
	return validate_dynlist(value, check_endpoint)
end

o = s:option(DynamicList, "local_device", translate("Extra local interfaces"))
o.description = translate("Optional. The OpenWrt LAN interface is detected automatically. Never add WAN, PPPoE, or an upstream interface.")
o.validate = function(self, value)
	return validate_dynlist(value, check_iface)
end

m:appendTemplate("/killswitch/status_rules")

return api.return_map(m)
