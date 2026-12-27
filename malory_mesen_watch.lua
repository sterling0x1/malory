-- Bundled Malory NES watch preview. No network access.
assert(io and os, "Enable I/O and OS access in Mesen's Script Window settings")
local proc = assert(io.open("/proc/self/stat"))
local line = proc:read("*l")
proc:close()
local pid = assert(line:match("^(%d+) "))
local index, ticks = 0, nil
for field in line:match("^.*%) (.*)$"):gmatch("%S+") do
    index = index + 1
    if index == 20 then ticks = field; break end
end
local path = assert(os.getenv("XDG_RUNTIME_DIR")) .. "/malory-mesen-watch-v4-" .. pid .. "-" .. assert(ticks)
local cpu, bus, ram = emu.cpuType.nes, emu.memType.nesMemory, emu.memType.nesInternalRam
local event = emu.callbackType
local seen, watch, hit, lastWrite, pc, opcode, dummy
local expires = 0
local execRef, writeRef
local epoch = 0
local scriptKey = launchId or string.rep("0", 24)
local generation = scriptKey .. "-" .. tostring(os.time()) .. "-" .. tostring({}):gsub("[^%w]", "")
local stores = {
    [0x85]="zp", [0x95]="zpx", [0x8d]="abs", [0x9d]="absx", [0x99]="absy",
    [0x86]="zp", [0x96]="zpy", [0x8e]="abs",
    [0x84]="zp", [0x94]="zpx", [0x8c]="abs",
    [0xe6]="zp", [0xf6]="zpx", [0xee]="abs", [0xfe]="absx",
    [0xc6]="zp", [0xd6]="zpx", [0xce]="abs", [0xde]="absx",
    [0x81]="indx", [0x91]="indy",
    [0x06]="zp", [0x16]="zpx", [0x0e]="abs", [0x1e]="absx", -- ASL
    [0x26]="zp", [0x36]="zpx", [0x2e]="abs", [0x3e]="absx", -- ROL
    [0x46]="zp", [0x56]="zpx", [0x4e]="abs", [0x5e]="absx", -- LSR
    [0x66]="zp", [0x76]="zpx", [0x6e]="abs", [0x7e]="absx"  -- ROR
}

local function readCode(address)
    local bytes, offsets = {}, {}
    for at = address, math.min(address + 29, 0xffff) do
        if at >= 0x2000 and at < 0x6000 then break end
        bytes[#bytes + 1] = string.format("%02X", emu.read(at, emu.memType.nesDebug))
        local physical = emu.convertAddress(at, bus, cpu)
        offsets[#offsets + 1] = physical and physical.memType == emu.memType.nesPrgRom
            and string.format("%X", physical.address) or "-"
    end
    return table.concat(bytes), table.concat(offsets, " ")
end

local function stop()
    if execRef then emu.removeMemoryCallback(execRef, event.exec, 0, 0xffff, cpu, bus) end
    if writeRef then emu.removeMemoryCallback(writeRef, event.write, watch, watch, cpu, ram) end
    execRef, writeRef, watch, pc, opcode = nil, nil, nil, nil, nil
end

local function invalidate()
    stop()
    hit, lastWrite = nil, nil
    epoch = epoch + 1
end

local function arm(address)
    stop()
    hit, lastWrite, watch, expires = nil, nil, address, os.time() + 60
    execRef = emu.addMemoryCallback(function(addr, op)
        pc, opcode, dummy = addr, op, nil
    end, event.exec, 0, 0xffff, cpu, bus)
    writeRef = emu.addMemoryCallback(function(addr, value)
        if hit then return end
        lastWrite = string.format("%04X %02X", addr, value)
        if not pc or not stores[opcode] then return end
        local regs = emu.getCpuState(cpu)
        local a, x, y, sp, ps = regs["a"], regs["x"], regs["y"], regs["sp"], regs["ps"]
        if not (a and x and y and sp and ps) then return end
        local debug = emu.memType.nesDebug
        local first = emu.read((pc + 1) & 0xffff, debug)
        local mode = stores[opcode]
        local effective = first
        if mode == "zpx" then effective = (first + x) & 0xff
        elseif mode == "zpy" then effective = (first + y) & 0xff
        elseif mode == "indx" or mode == "indy" then
            local base = mode == "indx" and ((first + x) & 0xff) or first
            effective = emu.read(base, ram) | (emu.read((base + 1) & 0xff, ram) << 8)
            if mode == "indy" then effective = (effective + y) & 0xffff end
        elseif mode ~= "zp" then
            effective = first | (emu.read((pc + 2) & 0xffff, debug) << 8)
            if mode == "absx" then effective = (effective + x) & 0xffff
            elseif mode == "absy" then effective = (effective + y) & 0xffff end
        end
        if effective ~= addr then return end
        local before = emu.read(addr & 0x7ff, ram)
        if opcode < 0x80 or opcode >= 0xc0 then
            -- Mesen reports both bus writes for these read-modify-write opcodes.
            if not dummy then dummy = before; return end
            before = dummy
        end
        local code, offsets = readCode(pc)
        hit = string.format("%04X %04X %02X %02X %02X %02X %02X %02X %02X %02X\n%s\n%s",
            pc, addr, opcode, value, a, x, y, sp, ps, before, code, offsets)
    end, event.write, address, address, cpu, ram)
end

local function serve()
    if execRef and (hit or os.time() >= expires) then stop() end
    local req = io.open(path .. ".request", "rb")
    if not req then return end
    local line = req:read(512)
    req:close()
    if not line then return end
    local nonce, deadline, op, binding, address, extra =
        line:match("^(%x+) (%d+) (%a+) ([%w%-]+) (%d+) ?(.*)$")
    if not nonce or nonce == seen or os.time() > tonumber(deadline) then return end
    -- Only the requested script answers. An older window may restart its
    -- own script when Mesen reloads a ROM during reconnection.
    if op == "hello" then
        if binding ~= "bind" and binding ~= scriptKey and binding:sub(1, #generation + 1) ~= generation .. "-" then return end
    elseif binding:sub(1, #generation + 1) ~= generation .. "-" then
        return
    end
    seen = nonce
    local ok, data = pcall(function()
        local rom = emu.getRomInfo()
        assert(rom and rom.fileSha1Hash and #rom.fileSha1Hash == 40 and emu.getMemorySize(ram) == 2048,
               "Load a NES game")
        local identity = generation .. "-" .. epoch .. "-" .. rom.fileSha1Hash:lower()
        if op == "hello" then return identity .. "\n" .. tostring(rom.name or ""):gsub("[%c]", " "):sub(1, 200) end
        if binding ~= identity then error("NES game changed. Connect debug again.", 0) end
        if op == "arm" then
            local offset = tonumber(address)
            assert(offset < 2048, "Watch address is outside NES RAM")
            arm(offset)
            return "armed"
        elseif op == "code" then
            local code, offsets = readCode(tonumber(address))
            assert(#code > 0, "Choose a CPU address in RAM or cartridge space")
            return code .. "\n" .. offsets
        elseif op == "patch" then
            local cpuAddress, expected, replacement = extra:match("^(%d+) (%x+) (%x+)$")
            local offset, prg = tonumber(address), emu.memType.nesPrgRom
            assert(expected and #expected == #replacement and #expected >= 2 and #expected <= 6 and #expected % 2 == 0,
                   "Invalid NES patch bytes")
            local count = #expected // 2
            assert(offset + count <= emu.getMemorySize(prg), "Patch is outside PRG ROM")
            cpuAddress = tonumber(cpuAddress)
            for i = 0, count - 1 do
                if cpuAddress < 65536 then
                    local physical = emu.convertAddress(cpuAddress + i, bus, cpu)
                    assert(physical and physical.memType == prg and physical.address == offset + i,
                           "PRG bank changed. Refresh Code before editing.")
                end
                assert(emu.read(offset + i, prg) == tonumber(expected:sub(2*i + 1, 2*i + 2), 16),
                       "Current code does not match the expected bytes")
            end
            for i = 0, count - 1 do
                emu.write(offset + i, tonumber(replacement:sub(2*i + 1, 2*i + 2), 16), prg)
            end
            for i = 0, count - 1 do
                assert(emu.read(offset + i, prg) == tonumber(replacement:sub(2*i + 1, 2*i + 2), 16),
                       "Could not verify live PRG edit")
            end
            return "patched"
        elseif op == "poll" then
            if hit then return hit end
            if lastWrite then
                return (execRef and "observed " or "unattributed ") .. lastWrite
            end
            return execRef and "waiting" or "expired"
        elseif op == "stop" then
            stop()
            hit, lastWrite = nil, nil
            return "stopped"
        end
        error("Unknown Malory command")
    end)
    local out = io.open(path .. ".temporary", "wb")
    if not out then return end
    out:write(nonce, "\n", ok and "ok\n" or "error\n", data)
    out:close()
    os.rename(path .. ".temporary", path .. ".reply")
end

emu.addEventCallback(serve, emu.eventType.endFrame)
emu.addEventCallback(invalidate, emu.eventType.reset)
emu.addEventCallback(invalidate, emu.eventType.stateLoaded)
