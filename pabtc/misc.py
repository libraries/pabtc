import base64

import pabtc.compact_size
import pabtc.hash
import pabtc.secp256k1
import pabtc.secp256k1_ecdsa
import pabtc.secp256k1_key


class Difficulty:
    # Difficulty: See https://en.bitcoin.it/wiki/Difficulty.

    @classmethod
    def target(cls, bits: int) -> int:
        assert bits >= 0x00
        assert bits <= 0xffffffff
        base = bits & 0xffffff
        # Since targets are never negative in practice, however, this means the largest legal value for the lower 24 bits
        # is 0x7fffff. Additionally, 0x008000 is the smallest legal value for the lower 24 bits since targets are always
        # stored with the lowest possible exponent.
        assert base >= 0x008000
        assert base <= 0x7fffff
        exps = bits >> 24
        if exps <= 3:
            return base >> (8 * (3 - exps))
        else:
            return base << (8 * (exps - 3))

    @classmethod
    def b(cls, bits: int) -> float:
        # Returns the bdiff. The formula of difficulty is difficulty_1_target / current_target (target is a 256 bit
        # number). The highest possible target (difficulty 1) is defined as 0x1d00ffff.
        return 0x00000000ffff0000000000000000000000000000000000000000000000000000 / cls.target(bits)

    @classmethod
    def p(cls, bits: int) -> float:
        # Returns the pdiff.
        return 0x00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff / cls.target(bits)

    @classmethod
    def hash_rate(cls, bits: int) -> float:
        # Get network hash rate results in a given difficulty. The result is in hashes per second.
        return cls.p(bits) * 2**32 / 600


class Message:
    def __init__(self, data: str) -> None:
        self.data = data

    def hash(self) -> bytearray:
        b = bytearray()
        # Text used to signify that a signed message follows and to prevent inadvertently signing a transaction.
        b.extend(pabtc.compact_size.encode(24))
        b.extend(bytearray('Bitcoin Signed Message:\n'.encode()))
        b.extend(pabtc.compact_size.encode(len(self.data)))
        b.extend(bytearray(self.data.encode()))
        return pabtc.hash.hash256(b)

    def sign(self, prikey: pabtc.secp256k1_key.PriKey) -> str:
        r, s, v = prikey.sign_ecdsa(self.hash())
        # Header Byte has the following ranges:
        #   27-30: P2PKH uncompressed
        #   31-34: P2PKH compressed
        #   35-38: Segwit P2SH
        #   39-42: Segwit Bech32
        # See: https://github.com/bitcoin/bips/blob/master/bip-0137.mediawiki.
        sig = bytearray([31 + v]) + bytearray(r.n.to_bytes(32)) + bytearray(s.n.to_bytes(32))
        return base64.b64encode(sig).decode()

    def pubkey(self, sig: str) -> pabtc.secp256k1_key.PubKey:
        m = pabtc.secp256k1.Fr(int.from_bytes(self.hash()))
        b = base64.b64decode(sig)
        assert b[0] >= 27
        v = (b[0] - 27) & 3
        r = pabtc.secp256k1.Fr(int.from_bytes(b[0x01:0x21]))
        s = pabtc.secp256k1.Fr(int.from_bytes(b[0x21:0x41]))
        return pabtc.secp256k1_key.PubKey.ec_decode(pabtc.secp256k1_ecdsa.pubkey(m, r, s, v))
