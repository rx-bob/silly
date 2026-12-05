require 'openssl'
require 'socket'
require 'timeout'

binary, certificate, key, ca = ARGV
raise 'usage: fixture.rb executable certificate key ca' unless ca
probes = 2.times.map { TCPServer.new('127.0.0.1', 0) }
ports = probes.map { |s| s.addr[1] }
probes.each(&:close)
stop_reader, stop_writer = IO.pipe
pid = spawn(binary, certificate, key, *ports.map(&:to_s), in: stop_reader)
stop_reader.close
begin
  Timeout.timeout(10) do
    sockets = ports.map do |port|
      socket = nil
      until socket
        begin
          socket = TCPSocket.new('127.0.0.1', port)
        rescue Errno::ECONNREFUSED
          raise 'runtime exited' if Process.waitpid(pid, Process::WNOHANG)
          sleep 0.01
        end
      end
      socket
    end
    config = OpenSSL::SSL::SSLContext.new
    config.ca_file = ca
    config.verify_mode = OpenSSL::SSL::VERIFY_PEER
    config.alpn_protocols = ['http/1.1']
    tls = OpenSSL::SSL::SSLSocket.new(sockets[1], config)
    tls.hostname = 'localhost'
    tls.connect
    raise 'ALPN mismatch' unless tls.alpn_protocol == 'http/1.1'
    [sockets[0], tls].each_with_index do |socket, index|
      socket.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      response = socket.read
      raise "wrong listener #{index}: #{response.inspect}" unless response.end_with?("listener:#{index}")
      socket.close
    end
    # Leave an incomplete ClientHello while shutdown cancels handshakes.
    stalled = TCPSocket.new('127.0.0.1', ports[1])
    stalled.write("\x16\x03\x03")
    stop_writer.write("x")
    stop_writer.close
    _, status = Process.wait2(pid)
    raise "runtime drain failed: #{status.inspect}" unless status.success?
    pid = nil
    stalled.close
  end
  puts 'mixed cleartext and verified TLS runtime listeners passed'
ensure
  Process.kill('TERM', pid) rescue nil if pid
  Process.wait(pid) rescue nil if pid
end
