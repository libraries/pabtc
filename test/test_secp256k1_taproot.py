import random

import pabtc


def test_tweak():
    for _ in range(4):
        prikey = pabtc.secp256k1_key.PriKey.random()
        pubkey = prikey.pubkey()
        merkle = bytearray(random.randbytes(32))
        prikey_tweak = pabtc.secp256k1_taproot.tweak_prikey(prikey, merkle)
        pubkey_tweak = pabtc.secp256k1_taproot.tweak_pubkey(pubkey, merkle)
        assert pubkey_tweak == prikey_tweak.pubkey()
