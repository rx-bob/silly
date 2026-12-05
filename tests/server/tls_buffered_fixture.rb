# Independent verifying client for the buffered HTTPS server fixture.
require 'openssl'
require 'socket'
require 'timeout'

binary, certificate, key, ca = ARGV
raise 'usage: fixture.rb executable certificate key ca' unless ca
probe = TCPServer.new('127.0.0.1', 0)
port = probe.addr[1]
probe.close
pid = spawn(binary, certificate, key, port.to_s)
begin
  Timeout.timeout(10) do
    socket = nil
    until socket
      begin
        socket = TCPSocket.new('127.0.0.1', port)
      rescue Errno::ECONNREFUSED
        raise 'server exited' if Process.waitpid(pid, Process::WNOHANG)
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
    raise 'ALPN mismatch' unless tls.alpn_protocol == 'http/1.1'
    # One write ensures request two can already be in provider or staging buffers.
    tls.write("GET /one HTTP/1.1\r\nHost: localhost\r\n\r\nGET /two HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    result = +''
    begin
      loop { result << tls.readpartial(4096) }
    rescue EOFError, OpenSSL::SSL::SSLError
      # This story closes the socket directly; bounded close_notify is E2.S2.
    end
    raise "wrong pipelined replies: #{result.inspect}" unless result.scan('HTTP/1.1 200 OK').length == 2 && result.include?('/one') && result.end_with?('/two')
    tls.close
    socket = TCPSocket.new('127.0.0.1', port)
    tls = OpenSSL::SSL::SSLSocket.new(socket, config)
    tls.hostname = 'localhost'
    tls.connect
    tls.write("GET /body HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n")
    interim = +''
    interim << tls.readpartial(4096) until interim.include?("\r\n\r\n")
    raise "missing 100 response: #{interim.inspect}" unless interim.start_with?('HTTP/1.1 100')
    tls.write('abc')
    tls.write('def')
    response = +''
    begin
      loop { response << tls.readpartial(4096) }
    rescue EOFError, OpenSSL::SSL::SSLError
    end
    raise "wrong body response: #{response.inspect}" unless response.start_with?('HTTP/1.1 200') && response.end_with?('/bodyabcdef')
    tls.close
  end
  puts 'verified TLS pipelining passed'
ensure
  Process.kill('TERM', pid) rescue nil
  Process.wait(pid) rescue nil
end
