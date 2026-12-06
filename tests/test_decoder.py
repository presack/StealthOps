"""Safe static payload decoder (never executes)."""

from __future__ import annotations

import base64
import json

from stealthops import decode


class TestDecoder:
    URL = "https://collect.drop-site.example/p.php"

    def test_methods(self) -> None:
        esc = "".join(r"\x%02x" % ord(c) for c in self.URL)
        js = "\n".join([
            'a=atob("%s");' % base64.b64encode(self.URL.encode()).decode(),
            "b=String.fromCharCode(%s);" % ",".join(str(ord(c)) for c in self.URL),
            'c="%s";' % esc,
            "d=[%s].map(x=>x^0x2a);" % ",".join(str(ord(c) ^ 0x2a) for c in self.URL),
            'e=atob("%s");' % base64.b64encode(bytes(ord(c) ^ 7 for c in self.URL)).decode(),
        ])
        got = {r["method"]: r for r in decode.public_view(decode.decode_payloads(js))}
        assert set(got) == {"base64", "fromcharcode", "escapes", "xor_array", "xor_bruteforce"}
        assert all(r["decoded"] == self.URL for r in got.values())
        assert got["xor_array"]["key"] == 0x2A and got["xor_bruteforce"]["key"] == 7
        assert all("_full" not in r for r in got.values())

    def test_nested_and_noise(self) -> None:
        inner = base64.b64encode(self.URL.encode()).decode()
        outer = base64.b64encode(f"location=atob('{inner}')".encode()).decode()
        got = decode.decode_payloads(f'x=atob("{outer}"); y=atob("aGVsbG8="); z=[1,2,3];')
        assert [r["method"] for r in got] == ["base64", "base64>base64"] and got[1]["decoded"] == self.URL

    def test_binary_and_garbage_ignored(self) -> None:
        blob = base64.b64encode(bytes(range(256))).decode()
        assert decode.decode_payloads(f'q=atob("{blob}"); w="{"A" * 30}";') == []


class TestDecoderXorKeyVar:
    def test_repeating_key(self) -> None:
        key, data = b"k3y!", b'{"gate":"https://evil-target.example/g.php"}'
        enc = bytes(v ^ key[i % len(key)] for i, v in enumerate(data))
        js = (f'var e=atob("{base64.b64encode(key).decode()}"), t=atob("{base64.b64encode(enc).decode()}");'
              "for(var n=0;n<t.length;n++)o[n]=t.charCodeAt(n)^e.charCodeAt(n%e.length);")
        got = decode.public_view(decode.decode_payloads(js))
        assert got[0]["method"] == "xor_key_var" and got[0]["json"] is True
        assert got[0]["decoded"] == data.decode() and got[0]["key"] == "k3y!"
