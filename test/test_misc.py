import random
import string

import pabtc


def test_message():
    for _ in range(4):
        prikey = pabtc.secp256k1_key.PriKey.random()
        pubkey = prikey.pubkey()
        msg = pabtc.misc.Message(''.join(random.choice(string.ascii_letters) for _ in range(random.randint(0, 1024))))
        sig = msg.sign(prikey)
        assert msg.pubkey(sig) == pubkey
