import pabtc


def test_der():
    for _ in range(256):
        r0 = pabtc.secp256k1.Fr.random()
        s0 = pabtc.secp256k1.Fr.random()
        r1, s1 = pabtc.der.decode(pabtc.der.encode(r0, s0))
        assert r0 == r1
        assert s0 == s1
