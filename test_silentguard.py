import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from silentguard import Endpoint, classify, parse_tasks, parse_netstat, select, format_csv, format_html, main


class Tests(unittest.TestCase):
    def test_scopes(self):
        expected = {'*:*':'unspecified', '0.0.0.0:0':'unspecified', '[::]:0':'unspecified', '127.0.0.1:5':'loopback', '[::1]:5':'loopback', '10.1.2.3:5':'private', '172.16.2.3:5':'private', '192.168.1.1:5':'private', '[fd00::1]:5':'private', '[fe80::1%9]:5':'link-local', '1.1.1.1:443':'global', '[::ffff:127.0.0.1]:4':'loopback', '224.0.0.1:5':'multicast', '100.64.0.1:5':'special', 'bad:5':'unknown'}
        for endpoint, scope in expected.items():
            with self.subTest(endpoint=endpoint):
                self.assertEqual(classify(endpoint), scope)

    def test_task_csv(self):
        self.assertEqual(parse_tasks('"name, test.exe","123","Console"\nINFO: empty'), {123:'name, test.exe'})

    def test_tcp_udp(self):
        rows = parse_netstat('header\n TCP 127.0.0.1:8 1.1.1.1:443 ESTABLISHED 42\n UDP [::]:5353 *:* 8', {42:'demo.exe'})
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].process, 'demo.exe')
        self.assertEqual(rows[1].state, '')
        self.assertEqual(rows[1].scope, 'unspecified')

    def test_malformed(self):
        self.assertEqual(parse_netstat('TCP nope\nUDP local remote bad\nTCP a b 12'), [])

    def test_filter(self):
        rows = [Endpoint('TCP','x','1.1.1.1:443','ESTABLISHED',1), Endpoint('UDP','y','*:*','',2)]
        self.assertEqual(select(rows,'TCP',1,True), rows[:1])
        self.assertEqual(select(rows,'UDP',None,True), [])

    def test_html_escaping(self):
        s = format_html([Endpoint('TCP','x','y','',1,'<script>bad</script>')], ['<img>'], 'sample')
        self.assertNotIn('<script>', s)
        self.assertIn('&lt;script&gt;', s)
        self.assertIn('&lt;img&gt;', s)

    def test_csv_formula(self):
        s = format_csv([Endpoint('TCP','x','y','',1,'=1+1')])
        self.assertIn("'=1+1", s)

    def test_sample_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as temp:
            dest = Path(temp) / 'report.json'
            self.assertEqual(main(['--sample','--format','json','--output',str(dest)]),0)
            self.assertIn('synthetic example',dest.read_text())
            self.assertEqual(main(['--sample','--output',str(dest)]),2)

    def test_live_non_windows(self):
        with patch('silentguard.sys.platform','linux'):
            self.assertEqual(main([]),2)

if __name__ == '__main__':
    unittest.main()
