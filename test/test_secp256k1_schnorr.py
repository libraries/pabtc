import random

import pabtc


def test_failure():
    for _ in range(4):
        pubkey = pabtc.secp256k1.Pt.random()
        m = bytearray(random.randbytes(32))
        r = pabtc.secp256k1.Pt.random()
        s = pabtc.secp256k1.Fr.random()
        assert not pabtc.secp256k1_schnorr.verify(pubkey, m, r, s)


def test_success():
    for _ in range(4):
        prikey = pabtc.secp256k1.Fr.random()
        pubkey = pabtc.secp256k1.G * prikey
        m = bytearray(random.randbytes(32))
        r, s = pabtc.secp256k1_schnorr.sign(prikey, m)
        assert pabtc.secp256k1_schnorr.verify(pubkey, m, r, s)
