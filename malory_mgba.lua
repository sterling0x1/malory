-- Malory v0.5.2 bridge for standalone mGBA 0.10+ Lua Scripting.
-- Load from Tools > Scripting > File > Load Script with a GBA ROM running.
-- Localhost only. No arbitrary command execution, no host process access.
local PORT = 47777
local clients = {}
local server, err = socket.bind('127.0.0.1', PORT)
if not server then
    console:error('Malory mGBA: unable to bind localhost: ' .. tostring(err))
    return
end
local okay, listenerr = server:listen(1)
if not okay then
    console:error('Malory mGBA: listen failed: ' .. tostring(listenerr))
    server:close()
    return
end

local banks = { wram = {0x40000, 0x02000000}, iwram = {0x8000, 0x03000000} }
local function reject(sock, msg)
    sock:send('ERR ' .. msg .. '\n')
end
local function process(sock, line)
    if line == 'VERSION' then
        sock:send('MALORY 3\n')
        return
    end
    if line == 'PING' then
        if not emu or emu:platform() ~= C.PLATFORM.GBA then
            reject(sock, 'Run a GBA game first')
        else
            local code = tostring(emu:getGameCode() or 'UNKNOWN'):gsub('[^%w]', '')
            local title = tostring(emu:getGameTitle() or 'GBA Game'):gsub('[\r\n]', ' ')
            sock:send('GBA ' .. (code ~= '' and code or 'UNKNOWN') .. ' ' .. title .. '\n')
        end
        return
    end
    if not emu or emu:platform() ~= C.PLATFORM.GBA then
        reject(sock, 'No GBA game')
        return
    end
    -- Compare domain RAM with guest CPU bus addressing without modifying the game.
    local pbank, poff = line:match('^PROBE (%a+) (%d+)$')
    if pbank then
        poff = tonumber(poff)
        local info = banks[pbank]
        if not info or not poff or poff < 0 or poff >= info[1] then
            reject(sock, 'Invalid probe address')
            return
        end
        local domain = emu.memory[pbank]:read8(poff)
        local bus = emu:read8(info[2] + poff)
        sock:send(string.format('PROBE %d %d\n',domain,bus))
        return
    end
    local bank, off, size = line:match('^READ (%a+) (%d+) (%d+)$')
    if bank then
        off, size = tonumber(off), tonumber(size)
        local info = banks[bank]
        if not info or not off or not size or size < 1 or size > 16384 or off + size > info[1] then
            reject(sock, 'Invalid RAM read')
            return
        end
        -- Address memory domains by relative offset, never scan ROM/IO.
        local bytes = emu.memory[bank]:readRange(off, size)
        if type(bytes) ~= 'string' or #bytes ~= size then
            reject(sock, 'Failed to read GBA RAM')
        else
            sock:send('DATA ' .. size .. '\n')
            local sent = 0
            while sent < size do
                -- mGBA socket.send returns the index of the last byte sent.
                -- Never silently drop a partial memory packet.
                local last, sendError = sock:send(bytes, sent+1, size)
                if not last or last <= sent then
                    error('GBA RAM transfer failed: ' .. tostring(sendError))
                end
                sent = last
            end
        end
        return
    end
    local wbank, woff, bits, value = line:match('^WRITE (%a+) (%d+) (%d+) (%d+)$')
    if wbank then
        woff, bits, value = tonumber(woff), tonumber(bits), tonumber(value)
        local info = banks[wbank]
        local width = bits and bits/8 or 0
        if not info or not woff or not value or (bits~=8 and bits~=16 and bits~=32)
           or woff % width ~= 0 or woff + width > info[1] or value < 0 or value >= 2^bits then
            reject(sock, 'Invalid guest write')
            return
        end
        local domain = emu.memory[wbank]
        if bits==8 then domain:write8(woff,value)
        elseif bits==16 then domain:write16(woff,value)
        else domain:write32(woff,value) end
        local readback = bits==8 and domain:read8(woff)
            or bits==16 and domain:read16(woff)
            or domain:read32(woff)
        if readback ~= value then reject(sock, 'Write did not persist')
        else sock:send('OK ' .. tostring(value) .. '\n') end
        return
    end
    reject(sock, 'Unsupported request')
end

server:add('received', function()
    local client, acceptError = server:accept()
    if not client then return end
    local token = tostring(client)
    clients[token] = {sock = client, input = ''}
    client:add('received', function()
        local state = clients[token]
        if not state then return end
        -- Bounded input; multiple pipelined commands can be handled.
        local chunk, receiveError = client:receive(4096)
        if not chunk then
            if receiveError ~= socket.ERRORS.AGAIN then
                clients[token] = nil
                client:close()
            end
            return
        end
        state.input = state.input .. chunk
        if #state.input > 4096 then
            clients[token] = nil
            client:close()
            return
        end
        while true do
            local ix = state.input:find('\n',1,true)
            if not ix then break end
            local line = state.input:sub(1,ix-1)
            state.input = state.input:sub(ix+1)
            local success, exception = pcall(process,client,line)
            if not success then reject(client, 'Bridge command error') end
        end
    end)
    client:add('error', function()
        clients[token] = nil
        client:close()
    end)
end)
console:log('Malory mGBA bridge listening on 127.0.0.1:' .. PORT)
