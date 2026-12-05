require 'openssl'
require 'socket'
require 'timeout'
binary, certificate, key, ca = ARGV
probe = TCPServer.new('127.0.0.1', 0)
port = probe.addr[1]
probe.close
input, control = IO.pipe
progress, output = IO.pipe
pid = spawn(binary, certificate, key, port.to_s, in: input, out: output)
input.close
output.close
begin
  Timeout.timeout(10) do
    socket = nil
    until socket
      begin
        socket = TCPSocket.new('127.0.0.1', port)
      rescue Errno::ECONNREFUSED
        raise 'runtime exited' if Process.waitpid(pid, Process::WNOHANG)
        sleep 0.01
      end
    end
    config = OpenSSL::SSL::SSLContext.new
    config.ca_file = ca
    config.verify_mode = OpenSSL::SSL::VERIFY_PEER
    config.alpn_protocols = ['http/1.1']
    tls = OpenSSL::SSL::SSLSocket.new(socket, config)
    tls.hostname = 'localhost'
    tls.connect
    tls.write("GET /block HTTP/1.1\r\nHost: localhost\r\n\r\n")
    raise 'executor did not start' unless progress.read(1) == 'B'
    tls.write("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
    control.write('s')
    raise 'shutdown did not return pending' unless progress.read(1) == 'P'
    control.write('r')
    raise 'runtime did not restart' unless progress.read(1) == 'N'
    next_socket = TCPSocket.new('127.0.0.1', port)
    next_tls = OpenSSL::SSL::SSLSocket.new(next_socket, config)
    next_tls.hostname = 'localhost'
    next_tls.connect
    next_tls.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    raise 'restart request failed' unless next_tls.read.end_with?('listener:0')
    next_tls.close
    control.write('s')
    control.close
    _, status = Process.wait2(pid)
    raise "resumed shutdown failed: #{status.inspect}" unless status.success?
    pid = nil
    tls.close
  end
  puts 'executor-backed TLS pending shutdown resumed after context owner released'
ensure
  Process.kill('TERM', pid) rescue nil if pid
  Process.wait(pid) rescue nil if pid
end
probe = TCPServer.new('127.0.0.1', 0)
port = probe.addr[1]
probe.close
input, control = IO.pipe
progress, output = IO.pipe
pid = spawn(binary, certificate, key, port.to_s, 'deliver', in: input, out: output)
input.close
output.close
begin
  Timeout.timeout(10) do
    socket = nil
    until socket
      begin
        socket = TCPSocket.new('127.0.0.1', port)
      rescue Errno::ECONNREFUSED
        raise 'runtime exited' if Process.waitpid(pid, Process::WNOHANG)
        sleep 0.01
      end
    end
    config = OpenSSL::SSL::SSLContext.new
    config.ca_file = ca
    config.verify_mode = OpenSSL::SSL::VERIFY_PEER
    tls = OpenSSL::SSL::SSLSocket.new(socket, config)
    tls.hostname = 'localhost'
    tls.connect
    tls.write("GET /block HTTP/1.1\r\nHost: localhost\r\n\r\n")
    raise 'executor did not start' unless progress.read(1) == 'B'
    tls.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    control.write('r')
    replies = tls.read
    raise "wrong executor replies: #{replies.inspect}" unless replies.scan('HTTP/1.1 200 OK').length == 2 && replies.scan('listener:0').length == 2
    control.write('s')
    control.close
    _, status = Process.wait2(pid)
    raise "drain failed: #{status.inspect}" unless status.success?
    pid = nil
    tls.close
  end
  puts 'executor-backed TLS and pipelined read-ahead passed'
ensure
  Process.kill('TERM', pid) rescue nil if pid
  Process.wait(pid) rescue nil if pid
end
probe = TCPServer.new('127.0.0.1', 0)
port = probe.addr[1]
probe.close
input, control = IO.pipe
progress, output = IO.pipe
pid = spawn(binary, certificate, key, port.to_s, 'drain', in: input, out: output)
input.close
output.close
begin
  Timeout.timeout(10) do
    socket = nil
    until socket
      begin
        socket = TCPSocket.new('127.0.0.1', port)
      rescue Errno::ECONNREFUSED
        raise 'runtime exited' if Process.waitpid(pid, Process::WNOHANG)
        sleep 0.01
      end
    end
    config = OpenSSL::SSL::SSLContext.new
    config.ca_file = ca
    config.verify_mode = OpenSSL::SSL::VERIFY_PEER
    tls = OpenSSL::SSL::SSLSocket.new(socket, config)
    tls.hostname = 'localhost'
    tls.connect
    tls.write("GET /block HTTP/1.1\r\nHost: localhost\r\n\r\n")
    raise 'executor did not start' unless progress.read(1) == 'B'
    control.write('h')
    raise 'handshake observer not armed' unless progress.read(1) == 'A'
    stalled = TCPSocket.new('127.0.0.1', port)
    stalled.write("\x16\x03\x03")
    raise 'stalled handshake did not reach provider' unless progress.read(1) == 'H'
    control.write('s')
    raise 'drain not active' unless progress.read(1) == 'D'
    control.write('r')
    control.close
    response = tls.read
    raise "drain lost admitted response: #{response.inspect}" unless response.start_with?('HTTP/1.1 200') && response.end_with?('listener:0')
    _, status = Process.wait2(pid)
    raise "drain failed: #{status.inspect}" unless status.success?
    pid = nil
    tls.close
    raise 'stalled handshake remained open' unless stalled.read(1).nil?
    stalled.close
  end
  puts 'stalled handshake cancelled while admitted executor reply drained'
ensure
  Process.kill('TERM', pid) rescue nil if pid
  Process.wait(pid) rescue nil if pid
end
probe = TCPServer.new('127.0.0.1', 0)
port = probe.addr[1]
probe.close
input, control = IO.pipe
progress, output = IO.pipe
pid = spawn(binary, certificate, key, port.to_s, 'blocked', in: input, out: output)
input.close
output.close
begin
  Timeout.timeout(10) do
    socket = nil
    until socket
      begin
        socket = TCPSocket.new('127.0.0.1', port)
      rescue Errno::ECONNREFUSED
        raise 'runtime exited' if Process.waitpid(pid, Process::WNOHANG)
        sleep 0.01
      end
    end
    socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_RCVBUF, 4096)
    config = OpenSSL::SSL::SSLContext.new
    config.ca_file = ca
    config.verify_mode = OpenSSL::SSL::VERIFY_PEER
    tls = OpenSSL::SSL::SSLSocket.new(socket, config)
    tls.hostname = 'localhost'
    tls.connect
    tls.write("GET /large HTTP/1.1\r\nHost: localhost\r\n\r\n")
    raise 'large response not admitted' unless progress.read(1) == 'B'
    raise 'provider did not block writing' unless progress.read(1) == 'W'
    control.write('s')
    raise 'blocked client did not reach drain deadline' unless progress.read(1) == 'P'
    control.write('r')
    control.close
    _, status = Process.wait2(pid)
    raise "blocked drain did not recover: #{status.inspect}" unless status.success?
    pid = nil
    tls.close
  end
  puts 'unread TLS reply reaches bounded drain deadline'
ensure
  Process.kill('TERM', pid) rescue nil if pid
  Process.wait(pid) rescue nil if pid
end

probe = TCPServer.new('127.0.0.1', 0)
port = probe.addr[1]
probe.close
input, control = IO.pipe
progress, output = IO.pipe
pid = spawn(binary, certificate, key, port.to_s, 'zero', in: input, out: output)
input.close
output.close
begin
  Timeout.timeout(10) do
    socket = nil
    until socket
      begin
        socket = TCPSocket.new('127.0.0.1', port)
      rescue Errno::ECONNREFUSED
        raise 'runtime exited' if Process.waitpid(pid, Process::WNOHANG)
        sleep 0.01
      end
    end
    socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_RCVBUF, 4096)
    config = OpenSSL::SSL::SSLContext.new
    config.ca_file = ca
    config.verify_mode = OpenSSL::SSL::VERIFY_PEER
    tls = OpenSSL::SSL::SSLSocket.new(socket, config)
    tls.hostname = 'localhost'
    tls.connect
    tls.write("GET /large HTTP/1.1\r\nHost: localhost\r\n\r\n")
    raise 'large response not admitted' unless progress.read(1) == 'B'
    control.write('s')
    raise 'blocked client did not reach drain deadline' unless progress.read(1) == 'P'
    control.write('r')
    control.close
    _, status = Process.wait2(pid)
    raise "blocked drain did not recover: #{status.inspect}" unless status.success?
    pid = nil
    tls.close
  end
  puts 'zero-timeout TLS shutdown returns a resumable handle'
ensure
  Process.kill('TERM', pid) rescue nil if pid
  Process.wait(pid) rescue nil if pid
end
probe = TCPServer.new('127.0.0.1', 0)
port = probe.addr[1]
probe.close
input, control = IO.pipe
progress, output = IO.pipe
pid = spawn(binary, certificate, key, port.to_s, 'stale', in: input, out: output)
input.close
output.close
begin
  Timeout.timeout(10) do
    config = OpenSSL::SSL::SSLContext.new
    config.ca_file = ca
    config.verify_mode = OpenSSL::SSL::VERIFY_PEER
    connect = lambda do
      raw = TCPSocket.new('127.0.0.1', port)
      ssl = OpenSSL::SSL::SSLSocket.new(raw, config)
      ssl.hostname = 'localhost'
      ssl.connect
      [raw, ssl]
    end
    old = nil
    until old
      begin
        old = connect.call
      rescue Errno::ECONNREFUSED
        raise 'runtime exited' if Process.waitpid(pid, Process::WNOHANG)
        sleep 0.01
      end
    end
    old[1].write("GET /block HTTP/1.1\r\nHost: localhost\r\n\r\n")
    raise 'executor did not start' unless progress.read(1) == 'B'
    old[0].close
    # One connection slot: successful replacement handshake proves old generation retired.
    replacement = nil
    until replacement
      begin
        replacement = connect.call
      rescue OpenSSL::SSL::SSLError, Errno::ECONNRESET, EOFError
        sleep 0.01
      end
    end
    replacement[1].write("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
    first = +''
    first << replacement[1].readpartial(4096) until first.include?('listener:0')
    raise "replacement request failed: #{first.inspect}" unless first.scan('HTTP/1.1 200 OK').length == 1
    control.write('r')
    replacement[1].write("GET /block HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    raise 'replacement executor did not start' unless progress.read(1) == 'B'
    second = replacement[1].read
    raise "stale result reached replacement: #{second.inspect}" unless second.scan('HTTP/1.1 200 OK').length == 1 && second.end_with?('listener:0')
    control.write('s')
    control.close
    _, status = Process.wait2(pid)
    raise "drain failed: #{status.inspect}" unless status.success?
    pid = nil
    replacement[1].close
  end
  puts 'stale executor result cannot reach replacement TLS session'
ensure
  Process.kill('TERM', pid) rescue nil if pid
  Process.wait(pid) rescue nil if pid
end
