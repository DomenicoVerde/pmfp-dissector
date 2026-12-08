--[[
	A simple yet useful Wireshark Lua dissector for PMFP (Ref. 3GPP TS 24 193 v19.6.0)
	Copyright (C) 2026 Domenico Verde (verde@romars.tech)
]]

local pmfp = Proto("pmfp", "Performance Measurement Function Protocol (TS 24.193)")
local F = pmfp.fields

-- Message types, Table 6.2.2.1-1
local msg_vals = {	"Echo request", 
					"Echo response", 
					"Access report", 
					"Acknowledgement",
					"PLR count request",
					"PLR count response", 
					"PLR report request", 
					"PLR report response",
					"UAD provisioning", 
					"UAT command", 
					"UAT complete", 
					"UAD provisioning complete",
					"TDS request", 
					"TDS response", 
					"TDR request", 
					"TDR response" }

-- Downlink distribution information IE, Table 6.2.2.8-1
local dl_dist_vals = {}
for i = 0, 10 do
	dl_dist_vals[i + 1] = string.format("%d%% over 3GPP, %d%% over non-3GPP", 100 - 10 * i, 10 * i)
end

-- Traffic Type IE, Table 6.2.2.11-1
local tot_vals = {
	[1] = "GBR",
	[2] = "Non-GBR",
}

-- IEs Encoding, Section 6.2.2
F.type    = ProtoField.uint8 ("pmfp.type", "Message type", base.DEC, msg_vals)
F.epti    = ProtoField.uint16("pmfp.epti", "EPTI", base.HEX)
F.a3a     = ProtoField.bool  ("pmfp.a3a", "A3A (3GPP access available)", 8, nil, 0x01)
F.an3a    = ProtoField.bool  ("pmfp.an3a", "AN3A (non-3GPP access available)", 8, nil, 0x02)
F.ri      = ProtoField.uint8 ("pmfp.ri", "Request identity")
F.padding = ProtoField.bytes ("pmfp.padding", "Padding")
F.dl_dist = ProtoField.uint8 ("pmfp.dl_distribution", "DL distribution", base.DEC, dl_dist_vals)
F.count   = ProtoField.uint32("pmfp.counting_result", "Counting result")
F.rc      = ProtoField.bool  ("pmfp.rc", "Restart counting", 8, nil, 0x01)
F.tot     = ProtoField.uint8 ("pmfp.tot", "Traffic type", base.DEC, tot_vals, 0x03)


-- Decoding of PMFP, as specified in Section 6.2
function pmfp.dissector(tvb, pinfo, tree)
	local len = tvb:len()
	if len < 3 then
		-- PMFP Length is at least 3 octects: Type (1 octet) and EPTI (2 octets)
		return 0 
	end

	-- Decoding message formats and IEs, Section 6.2.1
	local t = tvb(0, 1):uint()
	local info = string.format("%s, EPTI: 0x%04x", msg_vals[t] or "Unknown (Reserved)", tvb(1, 2):uint())
	pinfo.cols.protocol = "PMFP"
	local st = tree:add(pmfp, tvb())
	st:add(F.type, tvb(0, 1))
	st:add(F.epti, tvb(1, 2))

	if (t == 1 or t == 2) then
	-- Echo request/response: Request Identity (M), Padding (O)
		if len < 4 then
			st:add(tvb(), "Malformed: RI missing")
			info = info .. " [Malformed]"
		else
			st:add(F.ri, tvb(3, 1))
			if len > 4 then
			-- Decode Padding as TLV-E (IEI = 0x70)
				if tvb(4, 1):uint() == 0x70 and len >= 7 then
					local plen = tvb(5, 2):uint()
					local pi = st:add(F.padding, tvb(4))
					if len ~= 7 + plen then
						pi:append_text(string.format(" [Wrong padding length: declared %d, actual %d]", plen, len - 7))
						info = info .. " [Malformed]"
					end
				else
					st:add(tvb(4), "Malformed: Unexpected data after RI")
					info = info .. " [Malformed]"
				end
			end
		end

	elseif t == 3 then
	-- Access report: Access availability state (M)
		if len < 4 then
			st:add(tvb(), "Malformed: A3A/AN3A missing")
			info = info .. " [Malformed]"
		else
			st:add(F.a3a, tvb(3, 1))
			st:add(F.an3a, tvb(3, 1))
		end

	elseif t == 7 then
	-- PLR report request: Additional measurement indication (O)
		if len > 3 then
			if math.floor(tvb(3, 1):uint() / 16) == 0xA then
				local ami = st:add(tvb(3, 1), "Additional measurement indication")
				ami:add(F.rc, tvb(3, 1))
			else
				st:add(tvb(3), "Malformed: unexpected data after EPTI")
				info = info .. " [Malformed]"
			end
		end

	elseif t == 8 then
	-- PLR report response: Counting result (M), Additional measurement indication (O)
		if len < 7 then
			st:add(tvb(), "Malformed: Counting result missing")
			info = info .. " [Malformed]"
		else
			st:add(F.count, tvb(3, 4))
			if len > 7 then
				if math.floor(tvb(7, 1):uint() / 16) == 0xA then
					local ami = st:add(tvb(7, 1), "Additional measurement indication")
					ami:add(F.rc, tvb(7, 1))
				else
					st:add(tvb(7), "Malformed: unexpected data after Counting result")
					info = info .. " [Malformed]"
				end
			end
		end
	
	elseif t == 9 then
	-- UAD provisioning: DL distribution (M)
		if len < 4 then
			st:add(tvb(), "Malformed: DL distribution missing")
			info = info .. " [Malformed]"
		else
			st:add(F.dl_dist, tvb(3, 1))
		end
		
	elseif (t == 13 or t == 15) then
	-- TDS/TDR request: Traffic type (O)
		if len > 3 then
			if math.floor(tvb(3, 1):uint() / 16) == 0xB then
				local tot = st:add(tvb(3, 1), "Traffic type")
				tot:add(F.tot, tvb(3, 1))
			else
				st:add(tvb(3), "Malformed: unexpected data after EPTI")
				info = info .. " [Malformed]"
			end
		end
		
	else
	-- Other messages include only Type and EPTI
		if len > 3 then
			st:add(tvb(3), "Unexpected data after EPTI")
			info = info .. " [Malformed]"
		end
	end

	pinfo.cols.info:set("PMFP " .. info)
	return len
end

-- PMFP over UDP: ports are assigned dynamically, use "Decode As" for decoding
local udp_port = DissectorTable.get("udp.port")
udp_port:add_for_decode_as(pmfp)

-- PMFP over Ethernet: 3GPP IEEE MAC based protocol family, Section 6.3
local mac3gpp = Proto("mac3gpp", "3GPP IEEE MAC based protocol family envelope")
local G = mac3gpp.fields
G.subtype = ProtoField.uint8 ("mac3gpp.subtype", "Protocol subtype", base.DEC, { [1] = "PMFP" })
G.length  = ProtoField.uint16("mac3gpp.length",  "PMFP message length")

function mac3gpp.dissector(tvb, pinfo, tree)
	local len = tvb:len()
	if len < 3 then
	-- Envelope is at least 3 octets: Protocol subtype (1 octet) and PMFP message length (2 octets)
		return 0
	end

	local mt = tree:add(mac3gpp, tvb(0, 3))
	mt:add(G.subtype, tvb(0, 1))
	if tvb(0, 1):uint() ~= 1 then
	-- Check subtype is PMFP (other values are reserved)
		return len
	end
	mt:add(G.length, tvb(1, 2))

	-- Length sanity check
	local mlen = math.min(tvb(1, 2):uint(), len - 3)
	if mlen > 0 then
		pmfp.dissector(tvb(3, mlen):tvb(), pinfo, tree)
	end
	return len
end

DissectorTable.get("ethertype"):add(0xC35A, mac3gpp)
