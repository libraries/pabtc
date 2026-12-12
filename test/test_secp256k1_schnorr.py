import pabtc


def test_sign():
    for _ in range(4):
        prikey = pabtc.secp256k1.Fr.random()
        pubkey = pabtc.secp256k1.G * prikey
        m = pabtc.secp256k1.Fr.random()
        r, s = pabtc.secp256k1_schnorr.sign(prikey, m)
        assert pabtc.secp256k1_schnorr.verify(pubkey, m, r, s)
