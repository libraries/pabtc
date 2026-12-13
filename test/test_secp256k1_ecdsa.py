import pabtc


def test_failure():
    for _ in range(4):
        pubkey = pabtc.secp256k1.Pt.random()
        m = pabtc.secp256k1.Fr.random()
        r = pabtc.secp256k1.Fr.random()
        s = pabtc.secp256k1.Fr.random()
        assert not pabtc.secp256k1_ecdsa.verify(pubkey, m, r, s)


def test_success():
    for _ in range(4):
        prikey = pabtc.secp256k1.Fr.random()
        pubkey = pabtc.secp256k1.G * prikey
        m = pabtc.secp256k1.Fr.random()
        r, s, v = pabtc.secp256k1_ecdsa.sign(prikey, m)
        assert pabtc.secp256k1_ecdsa.verify(pubkey, m, r, s)
        assert pabtc.secp256k1_ecdsa.pubkey(m, r, s, v) == pubkey
