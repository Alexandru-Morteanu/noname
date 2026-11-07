import unittest

from tests.helpers import findings, host, port

IP = "192.168.1.10"


class RuleTrapsTest(unittest.TestCase):
    def test_only_open_state_counts(self):
        got, score = findings(host(IP, [port(3306, "mysql", state="filtered"),
                                        port(161, "snmp", proto="udp", state="open|filtered")]))
        self.assertEqual(got, set())
        self.assertEqual(score, 100)

    def test_service_name_not_port_number(self):
        got, _ = findings(host(IP, [port(2323, "telnet"), port(23, "tcpwrapped"), port(6380, "redis")]))
        self.assertEqual(got, {(IP, 2323, "TELNET_OPEN"), (IP, 6380, "DB_EXPOSED")})

    def test_http_admin_needs_plain_http_and_keyword(self):
        got, _ = findings(host(IP, [
            port(80, "http", title="Router Login"),
            port(443, "http", tunnel="ssl", title="Router Login"),
            port(8008, "http"),
            port(8080, "http", title="Welcome to nginx"),
            port(8081, "http", title="CONFIGURATION page"),
        ]))
        self.assertEqual(got, {(IP, 80, "HTTP_ADMIN_CLEARTEXT"), (IP, 8081, "HTTP_ADMIN_CLEARTEXT")})

    def test_redirect_to_login_is_not_a_title(self):
        script = ('<script id="http-title" output="Did not follow redirect to https://192.168.1.10/login">'
                  '<elem key="redirect_url">https://192.168.1.10/login</elem></script>')
        got, _ = findings(host(IP, [port(80, "http", script=script)]))
        self.assertEqual(got, set())

    def test_upnp_and_snmp_only_on_udp(self):
        got, _ = findings(host(IP, [port(1900, "upnp", proto="tcp"), port(5000, "upnp", proto="tcp"),
                                    port(161, "snmp", proto="tcp"), port(1900, "upnp", proto="udp")]))
        self.assertEqual(got, {(IP, 1900, "UPNP_EXPOSED")})

    def test_smb_one_finding_per_device(self):
        got, _ = findings(host(IP, [port(139, "netbios-ssn"), port(445, "microsoft-ds")]))
        self.assertEqual(got, {(IP, 445, "SMB_EXPOSED")})
        got, _ = findings(host(IP, [port(139, "netbios-ssn")]))
        self.assertEqual(got, {(IP, 139, "SMB_EXPOSED")})

    def test_outdated_vsftpd_gives_two_findings(self):
        got, score = findings(host(IP, [port(21, "ftp", product="vsftpd", version="2.3.4")]))
        self.assertEqual(got, {(IP, 21, "FTP_CLEARTEXT"), (IP, 21, "OUTDATED_SERVICE")})
        self.assertEqual(score, 70)
        got, _ = findings(host(IP, [port(21, "ftp", product="vsftpd", version="3.0.3")]))
        self.assertEqual(got, {(IP, 21, "FTP_CLEARTEXT")})

    def test_outdated_openssh_boundary(self):
        old, _ = findings(host(IP, [port(22, "ssh", product="OpenSSH", version="7.3p1 Debian")]))
        self.assertIn((IP, 22, "OUTDATED_SERVICE"), old)
        new, _ = findings(host(IP, [port(22, "ssh", product="OpenSSH", version="7.4")]))
        self.assertEqual(new, {(IP, 22, "SSH_OPEN")})
        older, _ = findings(host(IP, [port(22, "ssh", product="OpenSSH", version="6.6.1p1")]))
        self.assertIn((IP, 22, "OUTDATED_SERVICE"), older)

    def test_outdated_apache_iis(self):
        cases = [("Apache httpd", "2.2.34", True), ("Apache httpd", "2.4.58", False), ("Apache httpd", "1.3.42", True),
                 ("Microsoft IIS httpd", "7.5", True), ("Microsoft IIS httpd", "6.0", True),
                 ("Microsoft IIS httpd", "8.5", False), ("Microsoft IIS httpd", "10.0", False),
                 ("Apache Tomcat", "2.0", False)]
        for product, version, expected in cases:
            got, _ = findings(host(IP, [port(80, "http", product=product, version=version)]))
            self.assertEqual((IP, 80, "OUTDATED_SERVICE") in got, expected, f"{product} {version}")

    def test_outdated_samba_once_on_smb_port_and_ranges(self):
        got, _ = findings(host(IP, [port(139, "netbios-ssn", product="Samba smbd", version="3.6.25"),
                                    port(445, "microsoft-ds", product="Samba smbd", version="3.6.25")]))
        self.assertEqual(got, {(IP, 445, "SMB_EXPOSED"), (IP, 445, "OUTDATED_SERVICE")})
        got, _ = findings(host(IP, [port(445, "microsoft-ds", product="Samba smbd", version="3.X - 4.X")]))
        self.assertEqual(got, {(IP, 445, "SMB_EXPOSED")})
        got, _ = findings(host(IP, [port(445, "microsoft-ds", product="Samba smbd", version="4.15")]))
        self.assertEqual(got, {(IP, 445, "SMB_EXPOSED")})

    def test_unknown_device(self):
        got, _ = findings(host(IP, [port(8888, "sun-answerbook")], vendor=None, hostname=None))
        self.assertEqual(got, {(IP, None, "UNKNOWN_DEVICE")})
        got, _ = findings(host(IP, [], vendor=None, hostname=None))  # no open port
        self.assertEqual(got, set())
        got, _ = findings(host(IP, [port(8888, "x", state="filtered")], vendor=None, hostname=None))
        self.assertEqual(got, set())
        got, _ = findings(host(IP, [port(8888, "x")], vendor=None, hostname="known"))
        self.assertEqual(got, set())

    def test_duplicate_host_entries_are_deduplicated(self):
        h = host(IP, [port(23, "telnet")])
        got, score = findings(h, h)
        self.assertEqual(got, {(IP, 23, "TELNET_OPEN")})
        self.assertEqual(score, 80)

    def test_score_never_below_zero(self):
        ports = [port(p, "telnet") for p in range(2000, 2010)]
        _, score = findings(host(IP, ports))
        self.assertEqual(score, 0)


if __name__ == "__main__":
    unittest.main()


class NmapQuirksTest(unittest.TestCase):
    def test_mqtt_subscribe_overwrites_service_name(self):
        # nmap 7.99: <service name="mosquitto version 1.6.15"> + mqtt-subscribe script
        script = '<script id="mqtt-subscribe" output="Topics and their most recent payloads"/>'
        got, _ = findings(host(IP, [port(1883, "mosquitto version 1.6.15", script=script)]))
        self.assertEqual(got, {(IP, 1883, "MQTT_EXPOSED")})
