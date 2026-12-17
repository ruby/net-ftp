# frozen_string_literal: true

require "net/ftp"
require "test/unit"
require "timeout"

class FTPPQCTest < Test::Unit::TestCase
  HOST = "127.0.0.1"
  GROUP = "X25519MLKEM768"

  def test_pqc
    unless defined?(OpenSSL::SSL::SSLSocket) &&
           OpenSSL::SSL::SSLContext.method_defined?(:groups=) &&
           OpenSSL::SSL::SSLSocket.method_defined?(:group) &&
           OpenSSL::SSL::SSLSocket.method_defined?(:sigalg)
      omit "OpenSSL lacks the required TLS group or signature algorithm APIs"
    end

    params = { cert_store: issue_credentials, verify_mode: OpenSSL::SSL::VERIFY_PEER, verify_hostname: true }
    check_pqc_support(params)

    with_server(:serve_file) do |port|
      Net::FTP.open(nil, ssl: params, passive: true, open_timeout: 5, read_timeout: 5) do |ftp|
        ftp.connect(HOST, port)
        ftp.login
        assert_equal("test data", ftp.getbinaryfile("foo", nil))
      end
    end
  end

  private

  def issue_credentials
    begin
      ca_key = OpenSSL::PKey.generate_key("ML-DSA-65")
    rescue OpenSSL::PKey::PKeyError => e
      omit "ML-DSA-65 is unavailable: #{e.message}"
    end
    ca = issue_cert(1, "/CN=Test CA", ca_key, nil, ca_key)
    @key = OpenSSL::PKey.generate_key("ML-DSA-65")
    @cert = issue_cert(2, "/CN=Test server", @key, ca, ca_key)
    OpenSSL::X509::Store.new.tap { |store| store.add_cert(ca) }
  end

  def issue_cert(serial, subject, key, issuer, signing_key)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = serial
    cert.subject = OpenSSL::X509::Name.parse(subject)
    cert.issuer = issuer ? issuer.subject : cert.subject
    cert.public_key = key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 3600
    ef = OpenSSL::X509::ExtensionFactory.new(issuer || cert, cert)
    if issuer
      cert.add_extension(ef.create_extension("subjectAltName", "IP:#{HOST}"))
    else
      cert.add_extension(ef.create_extension("basicConstraints", "CA:TRUE", true))
      cert.add_extension(ef.create_extension("keyUsage", "keyCertSign", true))
    end
    cert.sign(signing_key, nil)
    cert
  end

  # Probe OpenSSL separately because system policy may disable PQC.
  def check_pqc_support(params)
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.set_params(params)
    with_server(:accept_tls) do |port|
      TCPSocket.open(HOST, port) do |sock|
        ssl = OpenSSL::SSL::SSLSocket.new(sock, ctx)
        ssl.hostname = HOST
        ssl.connect
        ssl.read(1) # Wait for the server to finish its handshake and close.
      ensure
        ssl&.close
      end
    end
  rescue OpenSSL::SSL::SSLError => e
    raise unless /SSL_CTX_set1_groups_list|no (suitable|shared) (key share|signature algorithm|cipher)/i.match?(e.message)
    omit "ML-KEM and ML-DSA are unavailable: #{e.message}"
  end

  def with_server(handler)
    TCPServer.open(HOST, 0) do |tcp|
      server = Thread.new do
        sock = tcp.accept
        send(handler, sock)
      ensure
        sock&.close
      end
      server.report_on_exception = false
      Timeout.timeout(10) do
        yield tcp.addr[1]
        server.value
      end
    ensure
      server.kill.join(1) if server && !server.join(1)
    end
  end

  def accept_tls(sock)
    # A fresh context prevents session resumption on the data connection.
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.cert = @cert
    ctx.key = @key
    ctx.groups = GROUP
    ssl = OpenSSL::SSL::SSLSocket.new(sock, ctx)
    ssl.accept
    assert_equal(["TLSv1.3", GROUP, "mldsa65"], [ssl.ssl_version, ssl.group, ssl.sigalg])
    yield ssl if block_given?
  ensure
    ssl&.close
  end

  def serve_file(sock)
    sock.print("220 Ready\r\n")
    assert_equal("AUTH TLS\r\n", sock.gets)
    sock.print("234 Proceed\r\n")
    accept_tls(sock) do |control|
      assert_equal("PBSZ 0\r\n", control.gets)
      control.print("200 OK\r\n")
      assert_equal("PROT P\r\n", control.gets)
      control.print("200 OK\r\n")
      assert_equal("USER anonymous\r\n", control.gets)
      control.print("230 Logged in\r\n")
      assert_equal("TYPE I\r\n", control.gets)
      control.print("200 OK\r\n")
      assert_equal("PASV\r\n", control.gets)
      TCPServer.open(HOST, 0) do |data|
        port = data.addr[1].divmod(256).join(",")
        control.print("227 Entering Passive Mode (127,0,0,1,#{port})\r\n")
        assert_equal("RETR foo\r\n", control.gets)
        control.print("150 Opening data connection\r\n")
        conn = data.accept
        accept_tls(conn) { |ssl| ssl.write("test data") }
      ensure
        conn&.close
      end
      control.print("226 Transfer complete\r\n")
    end
  end
end
