-- ecac2_dissector.lua
-- Emmanuel Corels Academy | Lesson 39: Custom Lua Dissector for ECAC2 Binary C2 Protocol

local ecac2_proto = Proto("ecac2", "ECA Custom Binary C2 Protocol")

local opcodes = {
    [1] = "HEARTBEAT",
    [2] = "EXEC_CMD",
    [3] = "EXFIL_CHUNK"
}

local f_magic       = ProtoField.uint16("ecac2.magic",       "Magic Header",   base.HEX)
local f_version     = ProtoField.uint8 ("ecac2.version",     "Version",        base.DEC)
local f_opcode      = ProtoField.uint8 ("ecac2.opcode",      "Opcode",         base.DEC, opcodes)
local f_session_id  = ProtoField.uint32("ecac2.session_id",  "Session ID",     base.DEC)
local f_payload_len = ProtoField.uint16("ecac2.payload_len", "Payload Length", base.DEC)
local f_payload     = ProtoField.string("ecac2.payload",     "Payload")

ecac2_proto.fields = { f_magic, f_version, f_opcode, f_session_id, f_payload_len, f_payload }

function ecac2_proto.dissector(buffer, pinfo, tree)
    local length = buffer:len()
    if length < 10 then return end

    local magic = buffer(0, 2):uint()
    if magic ~= 0xECA2 then return end

    local version     = buffer(2, 1):uint()
    local opcode      = buffer(3, 1):uint()
    local session_id  = buffer(4, 4):uint()
    local payload_len = buffer(8, 2):uint()
    local op_name     = opcodes[opcode] or "UNKNOWN"

    pinfo.cols.protocol = "ECAC2"

    local subtree = tree:add(ecac2_proto, buffer(), "ECA Custom Binary C2 Protocol")
    subtree:add(f_magic,       buffer(0, 2))
    subtree:add(f_version,     buffer(2, 1))
    subtree:add(f_opcode,      buffer(3, 1))
    subtree:add(f_session_id,  buffer(4, 4))
    subtree:add(f_payload_len, buffer(8, 2))

    local payload_str = ""
    if payload_len > 0 and length >= (10 + payload_len) then
        local payload_range = buffer(10, payload_len)
        subtree:add(f_payload, payload_range)
        payload_str = payload_range:string()
    end

    pinfo.cols.info = string.format("[%s] sess=%d len=%d payload=%s",
        op_name, session_id, payload_len, payload_str)
end

local udp_port = DissectorTable.get("udp.port")
udp_port:add(4444, ecac2_proto)
