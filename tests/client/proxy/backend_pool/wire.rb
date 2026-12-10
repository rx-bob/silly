#!/usr/bin/env ruby

require "digest"
require "net/http"
require "tmpdir"
require_relative "../../../support/contracts/fixture_http"

class PoolWire
  DECODED_PAYLOAD = ("decoded-output-" * 150000).b.freeze
  DECODED_GZIP = FixtureHTTP.gzip(DECODED_PAYLOAD).freeze
  State = Struct.new(:events, :release, :records, :active, :lock, :peers, :closed, :request_closes, :request_auth, :next_id, :peak_active)

  def initialize
    @state = State.new(Queue.new, Queue.new, [], {}, Mutex.new, {}, {}, {}, {}, 0, 0)
  end

  def assert(condition, message)
    raise FixtureHTTP::Error, message unless condition
  end

  class OriginServer < FixtureHTTP::Server
    def initialize(member, handler, state, tls: nil)
      @member = member
      @state = state
      super(handler, tls: tls)
    end

    private

    def accept_client(socket)
      port = socket.peeraddr[1]
      id = @state.lock.synchronize do
        @state.next_id += 1
        @state.peers[[@member, port]] = @state.next_id
      end
      super
    ensure
      @state.lock.synchronize do
        @state.active.delete([@member, id])
        @state.peers.delete([@member, port])
        @state.closed[id] = FixtureHTTP.monotonic
      end
    end
  end

  def origin(member)
    state = @state
    Class.new do
      define_method(:initialize) { |exchange| @exchange = exchange }
      define_method(:respond) do
        ex = @exchange
        id = state.lock.synchronize { state.peers.fetch([member, ex.peer_port]) }
        if ex.path.end_with?("/disconnect")
          row = [member, id, ex.path, "not-read"]
          state.lock.synchronize { state.records << row }
          ex.close_connection = true
          next
        end
        data = ex.request_body
        row = [member, id, ex.path, Digest::SHA256.hexdigest(data)]
        state.lock.synchronize do
          state.records << row
          state.active[[member, id]] = true unless ex.path.start_with?("/direct")
          state.peak_active = [state.peak_active, state.active.length].max
          state.request_closes[ex.path] = ex.headers.get("Connection", "").downcase == "close"
          state.request_auth[ex.path] = ex.headers.get("Authorization", "")
        end
        if ex.path.end_with?("/decoded-held")
          state.events.push(row)
          ex.send_response(200)
          ex.send_header("Content-Type", "text/plain")
          ex.send_header("Content-Encoding", "gzip")
          ex.send_header("Content-Length", DECODED_GZIP.bytesize)
          ex.end_headers
          ex.write(DECODED_GZIP)
          ex.flush
          next
        end
        if ex.path.include?("/held-")
          state.events.push(row)
          Timeout.timeout(15) { state.release.pop }
        end
        body = row.join("|")
        if ex.path.include?("/normal-status")
          ex.send_response(503, "Service Unavailable")
        else
          ex.send_response(200)
        end
        ex.send_header("Content-Type", "text/plain")
        ex.send_header("Content-Length", body.bytesize)
        if ex.path.include?("/close") || ex.path.include?("/held-")
          ex.send_header("Connection", "close")
          ex.close_connection = true
        end
        ex.end_headers
        if ex.path.end_with?("/periodic")
          body.bytes.each_slice((body.bytesize + 5) / 6) do |bytes|
            ex.write(bytes.pack("C*"))
            ex.flush
            sleep 0.09
          end
        else
          ex.write(body)
        end
        ex.close_connection = false if ex.path.include?("/zero-") || ex.path.start_with?("/direct-zero")
        ex.close_connection = true if ex.path.end_with?("/expire")
      end
    end
  end

  def request(port, path, data = nil, expected = "200")
    http = Net::HTTP.new("127.0.0.1", port, nil)
    http.open_timeout = 5
    http.read_timeout = 15
    req = data ? Net::HTTP::Post.new(path) : Net::HTTP::Get.new(path)
    req.body = data if data
    result = http.request(req)
    assert(result.code == expected, "#{path}: expected #{expected}, got #{result.code}: #{result.body}")
    row = result.body.split("|", 4)
    assert(row.length == 4, "#{path}: invalid response #{result.body}")
    row
  end

  def metrics(port)
    http = Net::HTTP.new("127.0.0.1", port, nil)
    result = http.get("/metrics")
    assert(result.code == "200", "metrics request failed")
    return nil if result.body == "disabled"
    fields = result.body.split(",").map { |v| Integer(v) }
    assert(fields.length == 18, "wrong metrics fields: #{fields}")
    fields
  end

  def unchanged_setup(before, after)
    return unless before
    assert(before[0, 4] == after[0, 4], "request changed owned declarations, name lookups or validation count")
  end

  def warm(port)
    before = metrics(port)
    rows = 64.times.map { |i| request(port, "/warm/item?sequence=#{i}") }
    assert(rows.all? { |r| r[0] == "A" && r[1] == rows[0][1] }, "64 warm requests did not reuse one backend connection")
    observed = @state.lock.synchronize { @state.records.count { |r| r[2].start_with?("/a/item?sequence=") } }
    assert(observed == 64, "warm backend observed #{observed} request heads")
    assert(rows[1][2] == "/a/item?sequence=1", "mount path/query mismatch: #{rows[1]}")
    after = metrics(port)
    if before
      unchanged_setup(before, after)
      assert(after[4] - before[4] == 1, "warm path selected more than once")
      assert(after[5] - before[5] == 63, "warm path did not grant 63 idle acquisitions")
      assert(after[6] - before[6] == 1, "warm path re-entered selector events")
      puts "instrumented warm64: one fresh selection/event, 63 idle grants, zero declaration work"
    end
    alias_row = request(port, "/alias/item?q=blue")
    assert(alias_row[0, 2] == rows[0][0, 2] && alias_row[2] == "/a/item?q=blue", "shared mounted pool mismatch")
    direct_before = metrics(port)
    direct = request(port, "/direct")
    direct_after = metrics(port)
    if direct_before
      unchanged_setup(direct_before, direct_after)
      assert(direct_before[4, 3] == direct_after[4, 3], "direct target performed pool operations")
      puts "instrumented direct target: zero pool selection or idle operations"
    end
    assert(direct[1] != rows[0][1], "direct target shared pooled connection")
    close_row = request(port, "/warm/close")
    assert(close_row[0, 2] == rows[0][0, 2], "warm close should reuse original connection")
    fresh = request(port, "/warm/item")
    assert(fresh[0] == "B", "warm reuse advanced cold RR choice: #{fresh}")
    puts "warm 64 requests: one physical connection, next cold RR=B; shared mount/path/query and direct isolation passed"
  end

  def cold(port)
    before = metrics(port)
    rows = 60.times.map { |i| request(port, "/cold/close?sequence=#{i}") }
    expected = ["A", "B", "B"] * 20
    assert(rows.map(&:first) == expected, "cold weighted RR sequence differs: #{rows.map(&:first)}")
    assert(rows.map { |r| r[0, 2] }.uniq.length == 60, "cold response close failed to produce 60 connections")
    observed = @state.lock.synchronize { @state.records.count { |r| r[2].include?("/close?sequence=") } }
    assert(observed == 60, "cold backend observed #{observed} request heads")
    after = metrics(port)
    if before
      unchanged_setup(before, after)
      assert(after[4] - before[4] == 60, "unexpected cold fresh selection count")
      assert(after[5] == before[5], "cold path granted idle connection")
      assert(after[6] - before[6] == 60, "unexpected cold selector events")
      puts "instrumented cold60: 60 fresh selections/events, zero idle grants"
    end
    puts "cold 60 distinct connections: A=20 B=40; consecutive windows exact"
  end

  def held(port, label, expected)
    thread = Thread.new { request(port, "/least/held-#{label}") }
    row = Timeout.timeout(10) { @state.events.pop }
    assert(row[0] == expected, "leastconn #{label}: expected #{expected}, got #{row}")
    thread
  end

  def least(port)
    threads = []
    threads << held(port, "first", "A")
    threads << held(port, "second", "B")
    threads << held(port, "third", "B")
    tie = request(port, "/least/close-tie")
    assert(tie[0] == "A", "weighted tie must select A: #{tie}")
    3.times { @state.release.push(true) }
    released = true
    threads.each(&:value)
    puts "leastconn overlapping active leases: A,B,B then A at ratio tie"
  ensure
    3.times { @state.release.push(true) } unless released
    threads&.each { |thread| thread.join(2) }
  end

  def isolation(port)
    a = request(port, "/one/item")
    b = request(port, "/two/item")
    again = request(port, "/one/next")
    assert(a[1] != b[1] && a[1] == again[1], "two named pools on same authority shared physical connection")
    assert(a[2] == "/one/item" && b[2] == "/two/item" && again[2] == "/one/next", "member path mismatch")
    payload = ("ordinary streamed upload\n" * 3000).b
    before = metrics(port)
    upload = request(port, "/fallback/upload", payload)
    after = metrics(port)
    if before
      assert(after[12] - before[12] == 1, "refusal did not lead to exactly one provider grant")
      assert(after[13] - before[13] == 1, "refused connection did not count as one pregrant retry")
    end
    assert(upload[0] == "A" && upload[2] == "/a/upload", "pre-delivery refusal did not choose remaining member")
    assert(upload[3] == Digest::SHA256.hexdigest(payload), "streamed upload digest differs")
    heads = @state.lock.synchronize { @state.records.count { |r| r[2] == "/a/upload" } }
    assert(heads == 1, "ordinary upload delivered #{heads} request heads")
    puts "same-authority pools isolated; pre-delivery refusal produced one streamed upload with matching digest (#{payload.bytesize} bytes)"
  end

  def equivalent_authority(port)
    cold = request(port, "/same/close")
    second = request(port, "/same/item")
    reused = request(port, "/same/again")
    assert(cold[2] == "/same-one/close" && second[2] == "/same-two/item", "same-authority cold members differ")
    assert(cold[1] != second[1], "closed member was not redialed")
    assert(reused[1] == second[1] && reused[2] == "/same-two/again", "reused connection lost member identity")
    status = request(port, "/same/normal-status", nil, "503")
    assert(status[2] == "/same-two/normal-status", "ordinary HTTP 503 changed member")
    seen = @state.lock.synchronize { @state.records.count { |r| r[2].end_with?("/normal-status") } }
    assert(seen == 1, "ordinary HTTP 503 was delivered to #{seen} origins")
    puts "equivalent authority members retained distinct prefixes and reused identity; ordinary 503 returned once"
  end

  def invalid_destinations(port)
    before = metrics(port)
    heads_before = @state.lock.synchronize { @state.records.length }
    %w[missing conflict invalid stale-handle unknown-handle].each do |path|
      http = Net::HTTP.new("127.0.0.1", port, nil)
      result = http.get("/#{path}")
      assert(result.code == "502", "#{path} configuration did not reject invalid destination")
    end
    after = metrics(port)
    if before
      unchanged_setup(before, after)
      assert(before[4, 3] == after[4, 3], "invalid destination selected a member")
    end
    heads_after = @state.lock.synchronize { @state.records.length }
    assert(heads_before == heads_after, "invalid destination delivered a backend request")
    puts "missing/conflicting/invalid/stale/unknown pool handles returned gateway error with no upstream work"
  end

  def cache_expiry(port)
    expiry = request(port, "/warm/expire")
    assert(expiry[0] == "B", "warm origin unexpectedly changed before idle expiry")
    Timeout.timeout(5) do
      sleep 0.01 while @state.lock.synchronize { @state.active.key?(["B", Integer(expiry[1])]) }
    end
    before = metrics(port)
    fresh = request(port, "/warm/after-expiry")
    assert(fresh[0] == "B" && fresh[1] != expiry[1], "expired idle socket did not cause fresh B selection")
    after = metrics(port)
    if before
      assert(after[4] - before[4] == 1, "expired idle caused more than one fresh selection")
      assert(after[12] - before[12] == 1, "expired idle request did not grant exactly once")
      assert(after[15] - before[15] <= 1, "expired idle retried repeatedly")
    end
    request(port, "/warm/close")
    next_row = request(port, "/warm/after-close")
    assert(next_row[0] == "A", "expired idle advanced RR window unexpectedly")
    puts "normal idle expiry: new physical B connection, then next fresh A"
  end

  def await_closed(row)
    id = Integer(row[1])
    Timeout.timeout(5) do
      loop do
        timestamp = @state.lock.synchronize { @state.closed[id] }
        return timestamp if timestamp
        sleep 0.005
      end
    end
  end

  def idle_lifetime(port)
    held = Thread.new { request(port, "/ttl/held-lifetime") }
    sibling = Timeout.timeout(10) { @state.events.pop }
    before = FixtureHTTP.monotonic
    first = request(port, "/ttl/idle-first")
    second = request(port, "/ttl/idle-second")
    assert(first[1] == second[1], "positive TTL did not reuse one physical peer")
    assert(first[1] != sibling[1].to_s, "active sibling was selected as idle")
    closed = await_closed(second)
    assert(closed - before < 5 && closed - before >= 0.075,
      "100ms idle lifetime closure outside generous monotonic window: #{closed - before}")
    assert(held.alive?, "idle closure interrupted the active sibling")
    assert(@state.lock.synchronize { @state.active[[sibling[0], sibling[1]]] },
      "active sibling transport closed at idle deadline")
    third = request(port, "/ttl/after-idle")
    assert(third[1] != second[1], "expired connection was reused")
    @state.release.push(true)
    held.value
    held = nil
    await_closed(third)
    periodic = request(port, "/ttl/periodic")
    await_closed(periodic)
    puts "100ms lifetime: physical reuse then EOF while sibling active; active periodic response completed"
  ensure
    if held
      @state.release.push(true)
      held.join(2)
    end
  end

  def decoded_lifetime(port)
    socket = TCPSocket.new("127.0.0.1", port)
    socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_RCVBUF, 4096)
    socket.write("GET /ttl-decoded/decoded-held HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    row = Timeout.timeout(5) { @state.events.pop }
    status, headers = Timeout.timeout(5) { FixtureHTTP.read_head(socket) }
    assert(status == 200, "decoded idle case did not start")
    await_closed(row)
    body = Timeout.timeout(15) { FixtureHTTP.read_body(socket, status, headers, "GET") }
    assert(body == DECODED_PAYLOAD, "decoded downstream output incomplete after upstream expiry")
    puts "decoded response: upstream retired at network completion before downstream output drained"
  ensure
    socket&.close
  end

  def route_lifetimes(port)
    long = request(port, "/ttl-long/long-first")
    sleep 0.13
    short = request(port, "/ttl/short-acquire")
    assert(long[1] != short[1], "short acquiring route extended old eligibility")
    await_closed(short)
    again = request(port, "/ttl/short-release")
    await_closed(again)
    newer = request(port, "/ttl-long/long-after")
    assert(newer[1] != again[1], "long acquiring route extended releasing deadline")
    puts "shared pool aliases obey acquiring age and original releasing deadline"
  end

  def zero_lifetime(port)
    before = metrics(port)
    rows = 16.times.map { |i| request(port, "/ttl-zero/zero-#{i}") }
    assert(rows.map { |r| r[1] }.uniq.length == 16, "zero TTL retained a physical connection")
    count = @state.lock.synchronize { @state.records.count { |r| r[2].start_with?("/one/zero-") } }
    assert(count == 16, "zero TTL received #{count} heads instead of 16")
    rows.each do |row|
      assert(@state.lock.synchronize { @state.request_closes[row[2]] },
        "zero TTL lacked transport-owned upstream Connection: close")
      await_closed(row)
    end
    after = metrics(port)
    if before
      unchanged_setup(before, after)
      assert(after[4] - before[4] == 16, "zero TTL did not select 16 fresh members")
      assert(after[5] == before[5], "zero TTL granted idle reuse")
      assert(after[6] - before[6] == 16, "zero TTL selector event count differed")
      puts "instrumented zero16: 16 fresh selections/events, zero idle grants, 16 physical IDs, 16 heads"
    end
  end

  def direct_lifetimes(port)
    before = metrics(port)
    first = request(port, "/direct-ttl/item?value=x")
    second = request(port, "/direct-ttl/next?value=y")
    assert(first[1] == second[1] && first[2] == "/direct-ttl/item?value=x",
      "explicit target lost URL or live physical reuse")
    await_closed(second)
    third = request(port, "/direct-ttl/after")
    assert(third[1] != second[1], "explicit target reused expired socket")
    zero = 2.times.map { |i| request(port, "/direct-zero/zero-#{i}") }
    assert(zero.map { |r| r[1] }.uniq.length == 2, "explicit zero reused a physical connection")
    zero.each do |row|
      assert(@state.lock.synchronize { @state.request_closes[row[2]] }, "explicit zero missed upstream close")
      await_closed(row)
    end
    auth_first = request(port, "/direct-auth/first")
    auth_second = request(port, "/direct-auth/second")
    assert(auth_first[1] == auth_second[1], "credential-bearing explicit URL did not reuse")
    auth = @state.lock.synchronize { @state.request_auth[auth_second[2]] }
    assert(auth == "Basic " + ["fixture:fixture"].pack("m0"), "explicit URL authorization no longer preserved")
    await_closed(auth_second)
    after = metrics(port)
    if before
      unchanged_setup(before, after)
      assert(after[4] == before[4] && after[6] == before[6], "explicit URL entered named-pool selection")
    end
    puts "legacy explicit URL: live reuse, idle EOF, zero distinct physical connections, no named selection"
  end

  def invalid_lifetimes(port)
    before = metrics(port)
    heads = @state.lock.synchronize { @state.records.length }
    %w[invalid-negative invalid-large].each do |path|
      http = Net::HTTP.new("127.0.0.1", port, nil)
      response = http.get("/#{path}")
      assert(response.code == "200" && response.body == "invalid limits", "embedded invalid limits not rejected")
    end
    assert(heads == @state.lock.synchronize { @state.records.length }, "invalid limits admitted an upstream request")
    after = metrics(port)
    unchanged_setup(before, after) if before
  end

  def disconnect(port)
    before = metrics(port)
    body = ("ordinary streamed upload\n" * 3000).b
    http = Net::HTTP.new("127.0.0.1", port, nil)
    http.read_timeout = 15
    result = http.post("/cold/disconnect", body)
    assert(result.code == "502", "origin disconnect did not produce gateway error: #{result.code}")
    heads = @state.lock.synchronize { @state.records.select { |r| r[2].end_with?("/disconnect") } }
    assert(heads.length == 1 && heads[0][0] == "A", "origin disconnect caused multiple deliveries: #{heads}")
    after = metrics(port)
    if before
      assert(after[4] - before[4] == 1, "postgrant disconnect selected another member")
      assert(after[12] - before[12] == 1, "postgrant disconnect granted more than once")
      assert(after[14] - before[14] == 1, "postgrant disconnect was not counted as one failure")
    end
    puts "ordinary upload disconnect: one provider grant, one gateway failure, no alternate delivery"
  end

  def cancellation(port)
    socket = TCPSocket.new("127.0.0.1", port)
    socket.write("GET /least/held-cancel HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    row = Timeout.timeout(10) { @state.events.pop }
    assert(row[0] == "A", "cancelled held request did not select A")
    socket.close
    sleep 0.25
    next_row = request(port, "/least/close-after-cancel")
    assert(next_row[0] == "A", "cancelled leastconn lease was retained")
    puts "ordinary downstream cancellation released held leastconn lease"
  ensure
    socket&.close unless socket&.closed?
    @state.release.push(true)
  end

  def untrusted(port)
    before = metrics(port)
    heads = @state.lock.synchronize { @state.records.length }
    http = Net::HTTP.new("127.0.0.1", port, nil)
    result = http.get("/untrusted/item")
    assert(result.code == "502", "certificate identity mismatch did not return gateway error")
    after = metrics(port)
    assert(@state.lock.synchronize { @state.records.length } == heads, "TLS verification failure delivered an HTTP head")
    if before
      assert(after[4] - before[4] == 1, "TLS verification failure selected another member")
      assert(after[12] == before[12], "TLS verification failure granted delivery")
      assert(after[13] == before[13], "TLS verification failure counted as recoverable connect error")
    end
    puts "local TLS certificate identity rejection: no provider grant, no alternate member"
  end

  def pressure(port)
    rows = 32.times.map do |index|
      row = request(port, "/pressure/#{index}/item")
      assert(row[2] == "/pressure/item", "pressure mounted path mismatch")
      count = @state.lock.synchronize { @state.active.length }
      assert(count <= 24, "pooled physical connection cap exceeded: #{count}")
      row
    end
    assert(rows.map { |row| row[1] }.uniq.length == 32, "pressure pools unexpectedly shared physical connections")
    count = @state.lock.synchronize { @state.active.length }
    assert(count < 24, "pressure did not evict inactive pools")
    puts "32 named pools under C=8: pooled physical connection count remained within 3C; #{count} connections remain"
  end

  def secured_origin(work)
    key = OpenSSL::PKey::RSA.new(2048)
    certificate = OpenSSL::X509::Certificate.new
    certificate.version = 2
    certificate.serial = 1
    certificate.subject = OpenSSL::X509::Name.parse("/CN=silly-loopback-origin")
    certificate.issuer = certificate.subject
    certificate.public_key = key.public_key
    certificate.not_before = Time.now - 60
    certificate.not_after = Time.now + 3600
    extensions = OpenSSL::X509::ExtensionFactory.new
    extensions.subject_certificate = certificate
    extensions.issuer_certificate = certificate
    certificate.add_extension(extensions.create_extension("basicConstraints", "CA:TRUE", true))
    certificate.add_extension(extensions.create_extension("keyUsage", "digitalSignature,keyEncipherment,keyCertSign", true))
    certificate.add_extension(extensions.create_extension("subjectAltName", "IP:127.0.0.1"))
    certificate.add_extension(extensions.create_extension("extendedKeyUsage", "serverAuth"))
    certificate.sign(key, OpenSSL::Digest::SHA256.new)
    ca = File.join(work, "pool-ca.pem")
    File.write(ca, certificate.to_pem)
    context = OpenSSL::SSL::SSLContext.new
    context.cert = certificate
    context.key = key
    [OriginServer.new("TLS", origin("TLS"), @state, tls: context).start, ca]
  end

  def https(port)
    first = request(port, "/secure/item?q=verified")
    again = request(port, "/secure/next")
    assert(first[0] == "TLS" && first[2] == "/secure/item?q=verified", "trusted HTTPS origin path differed")
    assert(again[0, 2] == first[0, 2] && again[2] == "/secure/next", "HTTPS connection did not reuse")
    puts "verified HTTPS origin: configured CA, retained path/query, and same TLS connection on reuse"
  end

  def run(executable)
    a = OriginServer.new("A", origin("A"), @state).start
    b = OriginServer.new("B", origin("B"), @state).start
    Dir.mktmpdir("silly-backend-wire") do |work|
      secure, ca = secured_origin(work)
      ready = File.join(work, "ready")
      stop = File.join(work, "stop")
      executable = File.expand_path(executable)
      child = FixtureHTTP::Child.new(executable, {
        "POOL_TLS" => "https://127.0.0.1:#{secure.port}",
        "POOL_BAD_TLS" => "https://localhost:#{secure.port}",
        "POOL_CA" => ca,
        "POOL_A" => "http://127.0.0.1:#{a.port}",
        "POOL_B" => "http://127.0.0.1:#{b.port}",
        "POOL_REFUSED" => "http://127.0.0.1:#{FixtureHTTP.refused_port}",
        "POOL_READY" => ready,
        "POOL_STOP" => stop
      })
      begin
        Timeout.timeout(15) do
          sleep 0.01 until File.file?(ready) || !child.running?
        end
        assert(child.running?, "embedded pool server failed during setup")
        port = Integer(File.read(ready))
        setup = metrics(port)
        assert(setup, "instrumented build missing metrics") if ENV["SILLY_POOL_REQUIRE_METRICS"]
        if setup
          assert(setup[0] == 42, "expected 42 successful registration calls: #{setup}")
          assert(setup[1] > 0 && setup[2] > 0 && setup[3] > 0, "missing setup metric evidence")
          puts "instrumented setup: registrations=#{setup[0]} owned bytes=#{setup[1]} URL validations=#{setup[2]} name comparisons=#{setup[3]}"
        end
        warm(port)
        cache_expiry(port)
        cold(port)
        disconnect(port)
        least(port)
        cancellation(port)
        isolation(port)
        equivalent_authority(port)
        invalid_destinations(port)
        https(port)
        untrusted(port)
        invalid_lifetimes(port)
        direct_lifetimes(port)
        idle_lifetime(port)
        decoded_lifetime(port)
        route_lifetimes(port)
        zero_lifetime(port)
        pressure(port)
        peak = @state.lock.synchronize { @state.peak_active }
        assert(peak <= 24, "origin-observed pooled peak exceeded 3C: #{peak}")
        puts "origin-observed peak named pool physical owners=#{peak}, socket cap=24"
        final = metrics(port)
        if final
          assert(final[7] <= 65536, "pending upload exceeded native window")
          assert(final[11] <= 24, "provider socket metric exceeded 3C")
          assert(final[16] > 0 && final[16] <= 24, "peak retained owner count outside cap: #{final[16]}")
          assert(final[17] >= final[16] && final[17] <= 24, "peak provider sockets outside cap: #{final[17]}")
          puts "instrumented size/pressure: peak pending upload=#{final[7]} slot=#{final[8]} pool=#{final[9]} suffix=#{final[10]} sockets=#{final[11]} peak_idle=#{final[16]} peak_sockets=#{final[17]}"
        end
        shutdown_peer = request(port, "/ttl-long/shutdown-idle")
        File.write(stop, "stop")
        status = child.wait(15)
        assert(status.success?, "embedded pool server did not shut down cleanly")
        await_closed(shutdown_peer)
      ensure
        if child.running?
          child.kill
          child.wait(5)
        end
        secure.shutdown
      end
    end
  ensure
    a&.shutdown
    b&.shutdown
  end
end

PoolWire.new.run(ARGV.fetch(0))
