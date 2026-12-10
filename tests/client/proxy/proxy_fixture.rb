#!/usr/bin/env ruby

require "tmpdir"
require_relative "../../support/contracts/fixture_http"

module ProxyFixture
  PAYLOAD = ((0..255).to_a.pack("C*") * 512).freeze
  COMPRESSED = FixtureHTTP.gzip(PAYLOAD).freeze
  HINT_GATE = Queue.new
  PREFIX = ("p" * 262144).freeze

  class Upstream
    def initialize(exchange)
      @exchange = exchange
    end

    def respond
      exchange = @exchange
      path = exchange.path.split("?", 2)[0]
      case path
      when "/hints", "/hints-gated", "/hints-configured-gated", "/hints-error"
        exchange.write("HTTP/1.1 100 Continue\r\n\r\n")
        exchange.write("HTTP/1.1 103 Early Hints\r\nX-Remove: omit\r\nConnection: X-Remove\r\n\r\n")
        exchange.write("HTTP/1.1 103 Early Hints\r\nLink: </one>\r\nLink: </two>\r\nX-Remove: omit\r\nConnection: X-Remove\r\n\r\n")
        exchange.write("HTTP/1.1 103 Early Hints\r\nLink: </three>\r\n\r\n")
        exchange.write("HTTP/1.1 102 Processing\r\n\r\n")
        exchange.flush
        Timeout.timeout(5) { HINT_GATE.pop } if path.end_with?("gated", "error")
        if path == "/hints-error"
          exchange.close_connection = true
          return
        end
        exchange.send_response(200)
        exchange.send_header("Trailer", "X-Backend-Trailer")
        exchange.send_header("Transfer-Encoding", "chunked")
        exchange.send_header("X-Final", "only")
        exchange.end_headers
        exchange.write("2\r\nok\r\n0\r\nX-Backend-Trailer: end\r\n\r\n")
        exchange.flush
        return
      when "/hints-release"
        HINT_GATE.push(true)
        fixed("ok".b)
        return
      when "/close-final", "/close-empty", "/close-head"
        close_headers = [
          ["Connection", "keep-alive, x-hop"],
          ["cOnNeCtIoN", " \tClOsE \t"],
          ["X-Hop", "not forwarded"]]
        if path == "/close-empty"
          fixed("".b, 204, close_headers)
        else
          fixed("ok".b, 200, close_headers)
        end
        exchange.close_connection = true
        return
      when "/silent-close"
        fixed("ok".b)
        exchange.close_connection = true
        return
      when "/close-enough"
        fixed("ok".b, 200, [["Connection", "close-enough"]])
        return
      when "/interim-close"
        exchange.raw("HTTP/1.1 103 Early Hints\r\nConnection: close\r\n\r\n")
        fixed("ok".b)
        return
      when "/stall-header"
        sleep 2
        fixed("late".b)
        return
      when "/stall-upload"
        sleep 2
        exchange.request_body
        fixed("uploaded".b)
        return
      when "/stall-body"
        exchange.send_response(200)
        exchange.send_header("Content-Length", "1000000")
        exchange.end_headers
        exchange.write("initial")
        exchange.flush
        sleep 2
        exchange.write("later")
        return
      when "/timing", "/timing-upload"
        if path == "/timing-upload" && exchange.request_body != "native timing upload"
          raise "timed upload body mismatch"
        end
        exchange.write("HTTP/1.1 103 Early Hints\r\nLink: </timing>\r\n\r\n")
        exchange.flush
        sleep 0.05
        exchange.send_response(200)
        exchange.send_header("Server-Timing", "upstream;dur=7")
        exchange.send_header("X-Upstream-Connection", exchange.peer_port.to_s)
        exchange.send_header("Trailer", "X-Upstream-Trailer, Server-Timing")
        exchange.send_header("Transfer-Encoding", "chunked")
        exchange.end_headers
        exchange.write("5\r\nfirst\r\n")
        exchange.flush
        sleep 0.1
        exchange.write("4\r\nlast\r\n0\r\nX-Upstream-Trailer: received\r\n")
        exchange.write("Server-Timing: upstream-trailer;dur=11\r\n\r\n")
        exchange.flush
        return
      when "/reset"
        exchange.send_response(200)
        exchange.send_header("Content-Length", "1000000")
        exchange.end_headers
        exchange.write("before-reset")
        exchange.flush
        sleep 0.15
        exchange.abort_reset
        return
      when "/identity/none", "/identity/server", "/identity/date", "/identity/both",
          "/identity/duplicates", "/identity/nominated"
        identity_response(exchange, path)
        return
      when "/duplex"
        exchange.send_response(200)
        exchange.send_header("Transfer-Encoding", "chunked")
        exchange.end_headers
        exchange.write(PREFIX.bytesize.to_s(16) + "\r\n" + PREFIX + "\r\n")
        exchange.flush
        body = exchange.request_body
        exchange.write(body.bytesize.to_s(16) + "\r\n" + body + "\r\n0\r\n\r\n")
        exchange.flush
        return
      when "/trailers", "/unannounced-trailers", "/unannounced-inspect-trailers", "/empty-trailers", "/connection-trailers"
        exchange.send_response(200)
        if path != "/unannounced-trailers" && path != "/unannounced-inspect-trailers"
          exchange.send_header("Trailer", path == "/connection-trailers" ? "X-Backend-Trailer, X-Hop" : "X-Backend-Trailer")
        end
        exchange.send_header("Connection", "X-Hop, close") if path == "/connection-trailers"
        exchange.send_header("Transfer-Encoding", "chunked")
        exchange.end_headers
        body = path == "/empty-trailers" ? "".b : "ok".b
        exchange.write(body.bytesize.to_s(16) + "\r\n" + body + "\r\n") unless body.empty?
        exchange.flush
        sleep 0.05
        exchange.write("0\r\nX-Backend-Trailer: bar\r\n")
        exchange.write("X-Backend-Trailer: baz\r\n") if path == "/trailers"
        exchange.write("X-Hop: secret\r\n") if path == "/connection-trailers"
        exchange.write("\r\n")
        exchange.flush
        return
      end
      exchange.request_body
      case path
      when "/health"
        fixed("healthy".b)
      when "/gzip"
        fixed(COMPRESSED, 200, [
          ["Content-Encoding", "gzip"],
          ["Content-Type", "application/octet-stream"]
        ])
      when "/audit"
        fixed("audited".b, 200, [["X-Audit", "visible"]])
      when "/large"
        fixed(PAYLOAD)
      when "/empty"
        fixed("".b, 204)
      when "/head"
        exchange.send_response(200)
        exchange.send_header("Content-Length", "123")
        exchange.send_header("Content-Encoding", "gzip")
        exchange.end_headers
      else
        fixed("unknown".b, 404)
      end
    end

    def fixed(body, code = 200, headers = [])
      exchange = @exchange
      exchange.send_response(code)
      exchange.send_header("Content-Length", body.bytesize.to_s)
      headers.each { |name, value| exchange.send_header(name, value) }
      exchange.end_headers
      return if exchange.command == "HEAD"

      exchange.write(body)
      exchange.flush
    end

    def identity_response(exchange, path)
      fields = []
      case path
      when "/identity/server"
        fields << ["sErVeR", "upstream-one"]
      when "/identity/date"
        fields << ["dAtE", "Thu, 01 Jan 1970 00:00:00 GMT"]
      when "/identity/both"
        fields << ["sErVeR", "upstream-one"]
        fields << ["dAtE", "Thu, 01 Jan 1970 00:00:00 GMT"]
      when "/identity/duplicates"
        fields << ["Server", "upstream-one"]
        fields << ["sErVeR", "upstream-two"]
        fields << ["Date", "Thu, 01 Jan 1970 00:00:00 GMT"]
        fields << ["dAtE", "Fri, 02 Jan 1970 00:00:00 GMT"]
      when "/identity/nominated"
        fields << ["Server", "nominated-server"]
        fields << ["Date", "Thu, 01 Jan 1970 00:00:00 GMT"]
        fields << ["Connection", "sErVeR, dAtE"]
      end
      body = "identity-origin"
      head = "HTTP/1.1 404 Not Found\r\n"
      fields.each { |name, value| head << "#{name}: #{value}\r\n" }
      head << "X-Repeated: first\r\nX-Repeated: second\r\n"
      head << "Content-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n"
      exchange.raw(head + body)
    end
  end

  class EchoUpstream < Upstream
    def respond
      if @exchange.path.start_with?("/echo")
        body = @exchange.request_body
        payload = JSON.generate(
          "method" => @exchange.command,
          "path" => @exchange.path,
          "headers" => @exchange.headers.raw_items,
          "body" => Base64.strict_encode64(body)
        ).b
        fixed(payload, 200, [
          ["Content-Type", "application/json"],
          ["Connection", "X-Response-Hop, close"],
          ["X-Response-Hop", "secret"],
          ["Set-Cookie", "a=1"],
          ["Set-Cookie", "b=2"]
        ])
      else
        super
      end
    end
  end

  def self.exchange(port, path, method = "GET", body = nil, headers = nil, chunks: nil)
    result = FixtureHTTP.request(port, method, path, (headers || {}).to_a,
      body: body, chunks: chunks,
      host: "127.0.0.1:#{port}",
      accept_encoding: "identity",
      close: true)
    rewrite = result[1].select { |name, _| name.casecmp("X-Proxy-Rewrite").zero? }.map(&:last)
    raise "final rewrite #{path} #{rewrite.inspect}" unless rewrite == ["once"]
    result
  end

  def self.fields(headers)
    result = {}
    headers.each { |name, value| result[name.downcase] = value }
    result
  end

  def self.healthy(port)
    deadline = FixtureHTTP.monotonic + 3
    while FixtureHTTP.monotonic < deadline
      begin
        status, _, body = exchange(port, "/health")
        return if status == 200 && body == "healthy"
      rescue StandardError

      end
      sleep 0.01
    end
    raise "upstream capacity was not reclaimed after downstream completion/cancellation"
  end

  def self.echo_cases(port, upstream)
    binary = (0..255).to_a.pack("C*") * 1024
    [
      ["/echo?x=1&x=2&empty=", nil, "127.0.0.1:#{upstream}"],
      ["/incoming/echo", "Bearer incoming", "downstream.example"],
      ["/override/echo", "Bearer supplied", "custom.upstream"]
    ].each do |path, auth, host|
      status, headers, body = exchange(port, path, "PATCH", binary,
        { "Host" => "downstream.example",
        "Authorization" => "Bearer incoming",
        "X-Override" => "incoming",
        "X-Request-Hop" => "drop-me",
        "Connection" => "X-Request-Hop, close",
        "X-End-To-End" => "kept",
        "Content-Type" => "application/octet-stream" })
      raise "#{path} status #{status}: #{body.inspect}" unless status == 200

      value = JSON.parse(body)
      seen = fields(value["headers"])
      unless value["method"] == "PATCH" && Base64.decode64(value["body"]) == binary
        raise "#{path} did not echo the request method or body"
      end
      raise "#{path} authorization #{seen.inspect}" unless seen["authorization"] == auth
      unless seen["host"] == host && seen["x-override"] == "configured"
        raise "#{path} host/override #{seen.inspect}"
      end
      unless !seen.key?("x-request-hop") && seen["x-end-to-end"] == "kept"
        raise "#{path} hop-by-hop forwarding #{seen.inspect}"
      end
      if fields(headers).key?("x-response-hop")
        raise "#{path} forwarded the nominated response hop header"
      end
      cookies = headers.select { |name, _| name.downcase == "set-cookie" }.map { |_, value| value }
      raise "#{path} cookies #{cookies.inspect}" unless cookies == ["a=1", "b=2"]
      if path.start_with?("/echo?") && value["path"] != "/echo?x=1&x=2&empty="
        raise "#{path} target #{value["path"].inspect}"
      end
    end
    status, _, body = exchange(port, "/rewrite/nested?q=one&q=two", "PUT", "rewrite".b)
    unless status == 200 && JSON.parse(body)["path"] == "/echo/nested?q=one&q=two"
      raise "rewrite target #{status} #{body.inspect}"
    end
    status, _, body = exchange(port, "/buffered", "POST", "\x00buffered\xff".b)
    unless status == 200 && Base64.decode64(JSON.parse(body)["body"]) == "\x00buffered\xff".b
      raise "buffered upload #{status} #{body.inspect}"
    end

    status, _, body = exchange(port, "/echo", "POST", nil, nil,
      chunks: ["chunk\x00".b, "ed\xff".b])
    unless status == 200 && Base64.decode64(JSON.parse(body)["body"]) == "chunk\x00ed\xff".b
      raise "dechunked upload #{status} #{body.inspect}"
    end
  end

  def self.response_cases(port)
    status, headers, body = exchange(port, "/gzip", "GET", nil, { "Accept-Encoding" => "gzip" })
    unless status == 200 && body == COMPRESSED && fields(headers)["content-encoding"] == "gzip"
      raise "gzip passthrough #{status} #{fields(headers).inspect}"
    end
    raise "gzip passthrough kept an upstream length" if fields(headers).key?("content-length")

    status, headers, body = exchange(port, "/auto/gzip", "GET", nil, { "Accept-Encoding" => "gzip" })
    raise "auto gzip body #{body.bytesize}" unless status == 200 && body == PAYLOAD
    if fields(headers).key?("content-encoding") || fields(headers).key?("content-length")
      raise "auto gzip framing #{fields(headers).inspect}"
    end

    status, headers, body = exchange(port, "/head", "HEAD")
    unless status == 200 && body == "".b && fields(headers)["content-length"] == "123"
      raise "head #{status} #{fields(headers).inspect}"
    end
    status, _, body = exchange(port, "/empty")
    raise "empty #{status} #{body.inspect}" unless status == 204 && body == "".b
    status, _, body = exchange(port, "/audit")
    raise "audit #{status} #{body.inspect}" unless status == 201 && body == "audited"
    status, _, body = exchange(port, "/cap")
    raise "cap #{status} #{body.inspect}" unless status == 502 && body == "upstream failure"
    status, _, body = exchange(port, "/mapped")
    raise "mapped #{status} #{body.inspect}" unless status == 599 && body == "mapped failure"
    status, _, body = exchange(port, "/__stats")
    unless status == 200 && body.split(",")[0, 2] == ["1", "7"]
      raise "stats #{status} #{body.inspect}"
    end
  end

  def self.identity_fields(headers, name)
    headers.select { |field, _| field.casecmp(name).zero? }.map(&:last)
  end

  def self.identity_expected(mode, missing_date, path)
    server = case mode
             when "on" then ["proxy-test"]
             when "off" then []
             when "preserve"
               if ["/identity/server", "/identity/both", "/identity/duplicates"].include?(path)
                 ["upstream-one"]
               else
                 []
               end
             end
    date = case path
           when "/identity/date", "/identity/both" then ["Thu, 01 Jan 1970 00:00:00 GMT"]
           when "/identity/duplicates" then ["Thu, 01 Jan 1970 00:00:00 GMT"]
           else
             if missing_date
               :generated
             else
               []
             end
           end
    if path == "/identity/nominated"
      date = if missing_date
               :generated
             else
               []
             end
      server = if mode == "on"
                 ["proxy-test"]
               else
                 []
               end
    end
    [server, date]
  end

  def self.check_identity_fields(protocol, status, headers, body, mode, missing_date, path)
    expected_server, expected_date = identity_expected(mode, missing_date, path)
    raise "#{protocol} #{path} status #{status}" unless status == 404
    raise "#{protocol} #{path} body #{body.inspect}" unless body == "identity-origin"
    actual_server = identity_fields(headers, "Server")
    actual_date = identity_fields(headers, "Date")
    raise "#{protocol} #{path} Server #{actual_server.inspect}" unless actual_server == expected_server
    if expected_date == :generated
      raise "#{protocol} #{path} Date #{actual_date.inspect}" unless actual_date.length == 1
      parsed = Time.httpdate(actual_date[0])
      raise "#{protocol} #{path} generated stale Date #{actual_date[0]}" if (Time.now - parsed).abs > 10
    else
      raise "#{protocol} #{path} Date #{actual_date.inspect}" unless actual_date == expected_date
    end
    repeats = identity_fields(headers, "X-Repeated")
    raise "#{protocol} #{path} duplicate unrelated fields #{repeats.inspect}" unless repeats == ["first", "second"]
  end

  def self.identity_cases(port, mode, missing_date)
    %w[none server date both duplicates nominated].each do |variant|
      path = "/identity/#{variant}"
      status, headers, body = exchange(port, path)
      check_identity_fields("HTTP/1", status, headers, body, mode, missing_date, path)
    end
    status, headers, body = exchange(port, "/mapped")
    raise "HTTP/1 local proxy error status/body #{status} #{body.inspect}" unless status == 599 && body == "mapped failure"
    raise "HTTP/1 local proxy error missing Date #{headers.inspect}" unless identity_fields(headers, "Date").length == 1
    expected_server = if mode == "on"
                        ["proxy-test"]
                      else
                        []
                      end
    raise "HTTP/1 local proxy error Server #{headers.inspect}" unless identity_fields(headers, "Server") == expected_server
    missing_value = if missing_date
                      "on"
                    else
                      "off"
                    end
    raise "HTTP/2 identity fixture failed" unless system("node", File.join(__dir__, "identity", "client.mjs"), port.to_s,
      mode, missing_value)
  end

  def self.read_chunked_trailers(socket)
    body = "".b
    trailers = []
    loop do
      size = socket.gets("\r\n")
      raise "missing downstream chunk size" unless size
      count = Integer(size.split(";", 2)[0].strip, 16)
      if count == 0
        loop do
          line = socket.gets("\r\n")
          raise "truncated downstream trailer section" unless line
          break if line == "\r\n"
          name, value = line.chomp("\r\n").split(":", 2)
          raise "malformed downstream trailer #{line.inspect}" unless value
          trailers << [name, value.sub(/\A[ \t]*/, "")]
        end
        break
      end
      body << socket.read(count)
      raise "truncated downstream chunk" unless socket.read(2) == "\r\n"
    end
    [body, trailers]
  end

  def self.trailer_cases(port)
    {
      "/unannounced-trailers" => ["ok".b, [["X-Backend-Trailer", "bar"]]],
      "/inspect-unannounced-trailers" => ["ok".b, [["X-Backend-Trailer", "bar"]]],
      "/inspect-trailers" => ["ok".b, [["X-Backend-Trailer", "bar"], ["X-Backend-Trailer", "baz"]]],
      "/trailers" => ["ok".b, [["X-Backend-Trailer", "bar"], ["X-Backend-Trailer", "baz"]]],
      "/empty-trailers" => ["".b, [["X-Backend-Trailer", "bar"]]],
      "/connection-trailers" => ["ok".b, [["X-Backend-Trailer", "bar"]]]
    }.each do |path, (expected_body, expected_trailers)|
      socket = TCPSocket.new("127.0.0.1", port)
      socket.write("GET #{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
      code, headers = FixtureHTTP.read_head(socket)
      unless fields(headers)["transfer-encoding"] == "chunked"
        body = FixtureHTTP.read_body(socket, code, headers, "GET")
        raise "#{path} missing chunked framing: status=#{code}, headers=#{headers.inspect}, body=#{body.inspect}"
      end
      body, trailers = read_chunked_trailers(socket)
      raise "#{path} status #{code}" unless code == 200
      raise "#{path} body #{body.inspect}" unless body == expected_body
      forwarded = trailers.reject { |name, _| name.downcase == "server-timing" }
      raise "#{path} trailers #{trailers.inspect}" unless forwarded == expected_trailers
      timing = trailers.select { |name, _| name.downcase == "server-timing" }.map(&:last).join(", ")
      %w[response total proxy.response proxy.total].each do |name|
        raise "#{path} missing #{name} trailer metric: #{timing.inspect}" unless timing.include?(name)
      end
      if path == "/connection-trailers"
        raise "forwarded nominated trailer announcement" if fields(headers).fetch("trailer", "").include?("X-Hop")
      end
    ensure
      socket.close if socket
    end
  end

  def self.coupled_close_cases(port)
    cases = {
      "/close-final" => [false, "GET", 200, "ok"],
      "/coupled/close-final" => [true, "GET", 200, "ok"],
      "/coupled/close-empty" => [true, "GET", 204, ""],
      "/coupled/close-head" => [true, "HEAD", 200, ""],
      "/coupled/close-final-inspect" => [true, "GET", 200, "ok"],
      "/coupled/close-injected" => [false, "GET", 200, "healthy"],
      "/coupled/close-enough" => [false, "GET", 200, "ok"],
      "/coupled/silent-close" => [false, "GET", 200, "ok"],
      "/coupled/interim-close" => [false, "GET", 200, "ok"],
      "/coupled/connection-trailers" => [true, "GET", 200, "ok"],
      "/coupled/health" => [false, "GET", 200, "healthy"]
    }
    cases.each do |path, (close, method, expected_status, expected_body)|
      Timeout.timeout(5) do
        socket = TCPSocket.new("127.0.0.1", port)
        socket.write("#{method} #{path} HTTP/1.1\r\nHost: localhost\r\n\r\n")
        code, headers = FixtureHTTP.read_head(socket)
        while code < 200
          code, headers = FixtureHTTP.read_head(socket)
        end
        if path == "/coupled/connection-trailers"
          body, trailers = read_chunked_trailers(socket)
          raise "missing coupled trailer: #{trailers.inspect}" unless trailers.include?(["X-Backend-Trailer", "bar"])
        else
          body = FixtureHTTP.read_body(socket, code, headers, method)
        end
        raise "#{path} status #{code} body #{body.inspect}" unless code == expected_status && body == expected_body
        actual = fields(headers)["connection"].to_s.downcase == "close"
        raise "#{path} expected close=#{close}: #{headers.inspect}" unless actual == close
        if close
          raise "missing downstream EOF for #{path}" unless socket.read(1).nil?
        else
          socket.write("GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
          status, head = FixtureHTTP.read_head(socket)
          raise "frontend not reusable after #{path}" unless status == 200 && FixtureHTTP.read_body(socket, status, head, "GET") == "healthy"
        end
      ensure
        socket&.close
      end
    end
  end

  def self.timing_case(port, path = "/timing", enabled = true, method = "GET", body = "")
    socket = TCPSocket.new("127.0.0.1", port)
    request = "#{method} #{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
    request << "Content-Length: #{body.bytesize}\r\n" unless body.empty?
    request << "\r\n#{body}"
    socket.write(request)
    code, headers = FixtureHTTP.read_head(socket)
    raise "timing status #{code}" unless code == 200
    head_timing = headers.select { |name, _| name.downcase == "server-timing" }.map(&:last).join(", ")
    expected_head = enabled ? %w[upstream proxy.idle proxy.connect proxy.request proxy.process] : %w[upstream]
    expected_head.each do |name|
      raise "missing #{name} in timing header: #{head_timing.inspect}" unless head_timing.include?(name)
    end
    generated = %w[connect request-header request-body request-total process response total proxy.idle
                   proxy.connect proxy.request proxy.process proxy.response proxy.total]
    if !enabled && generated.any? { |name| head_timing.include?("#{name};dur=") }
      raise "timing Off generated metrics: #{head_timing.inspect}"
    end
    raise "HTTP/1 timing response not chunked" unless fields(headers)["transfer-encoding"] == "chunked"
    body, trailers = read_chunked_trailers(socket)
    raise "timing body #{body.inspect}" unless body == "firstlast"
    trailer_timing = trailers.select { |name, _| name.downcase == "server-timing" }.map(&:last).join(", ")
    expected_tail = enabled ? %w[upstream-trailer proxy.response proxy.total] : %w[upstream-trailer]
    expected_tail.each do |name|
      raise "missing #{name} in timing trailers: #{trailer_timing.inspect}" unless trailer_timing.include?(name)
    end
    if !enabled && generated.any? { |name| trailer_timing.include?("#{name};dur=") }
      raise "timing Off generated trailers: #{trailer_timing.inspect}"
    end
    raise "upstream trailer lost: #{trailers.inspect}" unless trailers.include?(["X-Upstream-Trailer", "received"])
    fields(headers).fetch("x-upstream-connection")
  ensure
    socket.close if socket
  end

  def self.duplex(port)
    body = (0..255).to_a.pack("C*") * 4096
    socket = TCPSocket.new("127.0.0.1", port)
    socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_RCVBUF, 2048)
    socket.write("POST /duplex HTTP/1.1\r\nHost: localhost\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n")
    socket.write(body.byteslice(0, 1))

    code, headers = FixtureHTTP.read_head(socket)
    raise "duplex status #{code}" unless code == 200

    sleep 0.1
    failures = []
    sender = Thread.new do
      begin
        socket.write(body.byteslice(1, body.bytesize - 1))
      rescue StandardError => error
        failures << error
      end
    end
    sleep 0.1
    received = FixtureHTTP.read_body(socket, code, headers, "POST")
    sender.join(10)
    raise "duplex uploader still blocked" if sender.alive?
    raise "duplex upload failed: #{failures.first.inspect}" unless failures.empty?

    expected = PREFIX + body
    raise "duplex body #{received.bytesize} != #{expected.bytesize}" unless received == expected
  ensure
    begin
      socket.close
    rescue StandardError

    end if socket
  end

  def self.reset_and_cancel(port)


    before = exchange(port, "/__stats")[2].split(",").map(&:to_i)[6, 9]
    raise "abort tags must start unused: #{before.inspect}" unless before == [0] * 9

    socket = TCPSocket.new("127.0.0.1", port)
    socket.write("GET /reset HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    data = "".b
    loop do
      begin
        part = socket.readpartial(4096)
      rescue EOFError, Errno::ECONNRESET
        break
      end
      data << part
    end
    socket.close
    unless data.start_with?("HTTP/1.1 200 ") && data.include?("before-reset")
      raise "reset framing #{data.inspect}"
    end
    unless data.scan("HTTP/1.1").length == 1 && !data.end_with?("0\r\n\r\n")
      raise "reset framing #{data.inspect}"
    end
    healthy(port)
    ["/connect-stall", "/stall-upload", "/stall-header", "/stall-body"].each do |path|
      2.times do
        socket = TCPSocket.new("127.0.0.1", port)
        socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_LINGER, [1, 0].pack("ii"))
        if path == "/stall-upload"
          socket.write("POST /stall-upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000000\r\n\r\nabc")
        else
          socket.write("GET #{path} HTTP/1.1\r\nHost: localhost\r\n\r\n")
        end
        if path == "/stall-body"
          unless socket.readpartial(1024).start_with?("HTTP/1.1 200 ")
            raise "stall body did not start a response"
          end
        else
          sleep 0.05
        end
        socket.close
        healthy(port)
      end
    end
    after = exchange(port, "/__stats")[2].split(",").map(&:to_i)[6, 9]
    unless after == [1] * 9
      raise "exactly one cancellation for each tagged aborted stream: #{after.inspect}"
    end
  end

  def self.hint_head(socket)
    line = FixtureHTTP.read_line(socket)
    raise "missing hint head" unless line
    code = Integer(line.split(" ", 3)[1])
    headers = []
    loop do
      line = FixtureHTTP.read_line(socket)
      raise "truncated hint head" unless line
      break if line.empty?
      name, value = line.split(":", 2)
      raise "invalid hint field" unless value
      headers << [name.downcase, value.strip]
    end
    [code, headers]
  end

  def self.hint_exchange(port, path, version, extra, expected, error: false)
    socket = TCPSocket.new("127.0.0.1", port)
    socket.write("GET #{path} HTTP/#{version}\r\nHost: localhost\r\nConnection: close\r\n#{extra}\r\n")
    Timeout.timeout(8) do
      if expected
        wanted = [[103, [["link", "</one>"], ["link", "</two>"]]],
                  [103, [["link", "</three>"]]], [102, []]]
        if path == "/hints-configured-gated"
          configured = ["link", "</configured>"]
          early = ["x-proxy-early", "once"]
          wanted = [[103, [configured, early]], [103, [configured, early]]] +
            wanted.map { |code, headers| [code, code == 103 ? headers + [configured, early] : headers] }
        end
        blocks = wanted.length.times.map { hint_head(socket) }
        raise "observed #{blocks.inspect}" unless blocks == wanted
        HINT_GATE.push(true) if path.end_with?("gated", "error")
      end
      code, headers = hint_head(socket)
      raise "unexpected final #{code}, #{headers.inspect}" unless code == (error ? 502 : 200)
      raise "interim leaked to final" if fields(headers).key?("link") || fields(headers).key?("x-proxy-early")
      rewrite = headers.select { |name, _| name.casecmp("X-Proxy-Rewrite").zero? }.map(&:last)
      raise "incorrect final rewrite #{rewrite.inspect}" unless rewrite == ["once"]
      return if error
      raise "missing final field" unless fields(headers)["x-final"] == "only"
      if fields(headers)["transfer-encoding"] == "chunked"
        body, trailers = read_chunked_trailers(socket)
        forwarded = trailers.reject { |name, _| name.downcase == "server-timing" }
        raise "incorrect final trailer #{trailers.inspect}" unless forwarded == [["X-Backend-Trailer", "end"]]
      else
        body = FixtureHTTP.read_body(socket, code, headers, "GET")
      end
      raise "incorrect final body #{body.inspect}" unless body == "ok"
    end
  ensure
    socket.close if socket
  end

  def self.hint_cases(port, upstream, policy)
    if policy == "all"
      hint_exchange(port, "/hints-gated", "1.1", "", true)
      hint_exchange(port, "/hints-configured-gated", "1.1", "", true)
      hint_exchange(port, "/hints-error", "1.1", "", true, error: true)
      hint_exchange(port, "/hints", "1.1", "No-Early-Hints: 1\r\n", false)
      hint_exchange(port, "/hints", "1.1", "No-Early-Hints: 0\r\n", true)
      hint_exchange(port, "/hints", "1.1", "No-Early-Hints: 01\r\n", true)
      hint_exchange(port, "/hints", "1.1", "No-Early-Hints: 0\r\nNo-Early-Hints: 1\r\n", true)
      hint_exchange(port, "/hints", "1.1", "No-Early-Hints: 1\r\nNo-Early-Hints: 0\r\n", false)
      hint_exchange(port, "/hints", "1.0", "", false)
    else
      hint_exchange(port, "/hints", "1.1", "", false)
    end
    raise "HTTP/2 proxy hint fixture failed" unless system("node", File.join(__dir__, "proxy_hints.mjs"), port.to_s, upstream.to_s, policy)
    healthy(port)
    puts "proxy informational forwarding policy=#{policy} passed"
  end

  def self.run(executable, work, policy = "all", hints_only = false, identity_mode = nil, missing_date = true)
    server = FixtureHTTP::Server.new(EchoUpstream).start
    stall = FixtureHTTP::DrainServer.new(5).start
    refused = FixtureHTTP.refused_port
    ready = File.join(work, "ready")
    stop = File.join(work, "stop")
    env = {
      "SILLY_PROXY_UPSTREAM" => "http://127.0.0.1:#{server.port}",
      "SILLY_PROXY_REFUSED" => "http://127.0.0.1:#{refused}",
      "SILLY_PROXY_STALL" => "https://127.0.0.1:#{stall.port}",
      "SILLY_PROXY_READY" => ready,
      "SILLY_PROXY_STOP" => stop,
      "SILLY_PROXY_HINT_POLICY" => policy
    }
    if identity_mode
      env["SILLY_PROXY_IDENTITY_MODE"] = identity_mode
      env["SILLY_PROXY_MISSING_DATE"] = if missing_date
                                         "on"
                                       else
                                         "off"
                                       end
    end
    child = FixtureHTTP::Child.new(executable, env)
    shutdown_socket = nil
    begin
      deadline = FixtureHTTP.monotonic + 10
      port = nil
      while child.running? && FixtureHTTP.monotonic < deadline
        begin
          text = File.read(ready).strip
          if text.match?(/\A\d+\z/) && text.to_i.between?(1, 65_535)
            port = text.to_i
            break
          end
        rescue Errno::ENOENT

        end
        sleep 0.01
      end
      raise "proxy did not publish a complete port (#{child.poll.inspect})" if port.nil?

      healthy(port)
      if identity_mode
        identity_cases(port, identity_mode, missing_date)
      elsif hints_only
        hint_cases(port, server.port, policy)
      else
        echo_cases(port, server.port)
        response_cases(port)
        trailer_cases(port)
        coupled_close_cases(port)
        first_connection = timing_case(port)
        reused_connection = timing_case(port)
        raise "upstream timed connection was not reused" unless first_connection == reused_connection
        timing_case(port, "/timing-upload", true, "POST", "native timing upload")
        timing_case(port, "/timing-off", false)
        raise "HTTP/2 proxy trailer fixture failed" unless system("node", File.join(__dir__, "trailers", "proxy_trailers.mjs"), port.to_s)
        duplex(port)
        reset_and_cancel(port)
        hint_cases(port, server.port, policy)

        shutdown_socket = TCPSocket.new("127.0.0.1", port)
        shutdown_socket.write("GET /stall-body HTTP/1.1\r\nHost: localhost\r\n\r\n")
        unless shutdown_socket.readpartial(1024).start_with?("HTTP/1.1 200 ")
          raise "shutdown response did not start"
        end
        puts "proxy streaming, policies, framing, inspection and cancellation passed"
        $stdout.flush
      end
    ensure
      File.write(stop, "")
      begin
        child.wait(15)
      rescue FixtureHTTP::Error
        child.kill
        child.wait(5)
        raise
      end
      begin
        shutdown_socket.close
      rescue StandardError

      end if shutdown_socket
      server.shutdown
      stall.shutdown
    end
    raise "proxy exit status #{child.exitstatus.inspect}" unless child.exitstatus.zero?
  end
end

if $PROGRAM_NAME == __FILE__
  Dir.mktmpdir("silly-proxy-fixture-") do |directory|
    ProxyFixture.run(ARGV[0], directory)
  end
  ["default", "none"].each do |policy|
    Dir.mktmpdir("silly-proxy-hints-") do |directory|
      ProxyFixture.run(ARGV[0], directory, policy, true)
    end
  end
  %w[on off preserve].each do |mode|
    [true, false].each do |missing_date|
      Dir.mktmpdir("silly-proxy-identity-") do |directory|
        ProxyFixture.run(ARGV[0], directory, "none", false, mode, missing_date)
      end
    end
  end
end
