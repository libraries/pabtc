import random

import pabtc


def test_prikey_tweak():
    for _ in range(4):
        prikey = pabtc.secp256k1_key.PriKey.random()
        prikey = pabtc.secp256k1.Fr(prikey.n)
        pubkey = pabtc.secp256k1.G * prikey
        merkle = bytearray(random.randbytes(32))
        pubkey_tweak = pabtc.secp256k1_taproot.pubkey_tweak(pubkey, merkle)
        prikey_tweak = pabtc.secp256k1_taproot.prikey_tweak(prikey, merkle)
        assert pubkey_tweak == pabtc.secp256k1.G * prikey_tweak
