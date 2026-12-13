import itertools
import json

import pabtc.base58
import pabtc.config
import pabtc.der
import pabtc.hash
import pabtc.secp256k1
import pabtc.secp256k1_ecdsa
import pabtc.secp256k1_schnorr
import pabtc.secp256k1_taproot


class PriKey:
    # Bitcoin private key is an integer between 0 and n, where n is slightly smaller than 2**256.

    def __init__(self, n: int) -> None:
        assert n > 0
        assert n < pabtc.secp256k1.N
        self.n = n

    def __eq__(self, other) -> bool:
        return self.n == other.n

    def __repr__(self) -> str:
        return json.dumps(self.json())

    def ec(self) -> pabtc.secp256k1.Fr:
        # Convert the private key to secp256k1 field representation.
        return pabtc.secp256k1.Fr(self.n)

    @classmethod
    def ec_decode(cls, data: pabtc.secp256k1.Fr) -> PriKey:
        # Convert the secp256k1 field representation to private key.
        return PriKey(data.n)

    def hex(self) -> str:
        # Convert the private key to hex representation.
        return self.n.to_bytes(32).hex()

    @classmethod
    def hex_decode(cls, data: str) -> PriKey:
        # Convert the hex representation to private key.
        return PriKey(int.from_bytes(bytearray.fromhex(data)))

    def json(self) -> dict:
        # Convert the private key to json representation.
        return {
            'n': f'{self.n:064x}',
        }

    def pubkey(self) -> PubKey:
        # Get the ecdsa public key corresponding to the private key.
        pubkey = pabtc.secp256k1.G * pabtc.secp256k1.Fr(self.n)
        return PubKey(pubkey.x.n, pubkey.y.n)

    @classmethod
    def random(cls) -> PriKey:
        return PriKey(pabtc.secp256k1.Fr.random().n)

    def sign_ecdsa(self, data: bytearray) -> tuple[pabtc.secp256k1.Fr, pabtc.secp256k1.Fr, int]:
        # Sign a 32-byte data segment, returns the signature.
        assert len(data) == 32
        m = pabtc.secp256k1.Fr(int.from_bytes(data))
        for _ in itertools.repeat(0):
            r, s, v = pabtc.secp256k1_ecdsa.sign(pabtc.secp256k1.Fr(self.n), m)
            # We require that the S value inside ECDSA signatures is at most the curve order divided by 2 (essentially
            # restricting this value to its lower half range).
            # See: https://github.com/bitcoin/bips/blob/master/bip-0146.mediawiki
            if s.n * 2 >= pabtc.secp256k1.N:
                s = -s
                v ^= 1
            return r, s, v
        raise Exception('unreachable')

    def sign_ecdsa_der(self, data: bytearray) -> bytearray:
        # Sign a 32-byte data segment, returns the signature in der format.
        r, s, _ = self.sign_ecdsa(data)
        return pabtc.der.encode(r, s)

    def sign_schnorr(self, data: bytearray) -> bytearray:
        # Sign a 32-byte data segment, returns the signature.
        assert len(data) == 32
        m = pabtc.secp256k1.Fr(int.from_bytes(data))
        r, s = pabtc.secp256k1_schnorr.sign(pabtc.secp256k1.Fr(self.n), m)
        return bytearray(r.x.n.to_bytes(32) + s.n.to_bytes(32))

    def tr(self, merkle: bytearray) -> PriKey:
        # Get the taproot tweaked private key corresponding to the internal private key and the taproot tree merkle
        # root.
        return pabtc.secp256k1_taproot.tweak_prikey(self, merkle)

    def wif(self) -> str:
        # Convert the private key to wallet import format. This is the format supported by most third-party wallets.
        # See https://en.bitcoin.it/wiki/Wallet_import_format
        data = bytearray()
        data.append(pabtc.config.current.prefix.base58.wif)
        data.extend(self.n.to_bytes(32))
        # Also add a 0x01 byte at the end if the private key will correspond to a compressed public key.
        data.append(0x01)
        checksum = pabtc.hash.hash256(data)[:4]
        data.extend(checksum)
        return pabtc.base58.encode(data)

    @classmethod
    def wif_decode(cls, data: str) -> PriKey:
        # Convert the wallet import format to private key. This is the format supported by most third-party wallets.
        b = pabtc.base58.decode(data)
        assert len(b) in [37, 38]
        assert b[0] == pabtc.config.current.prefix.base58.wif
        if len(b) == 38:
            assert b[33] == 0x01
        assert pabtc.hash.hash256(b[:-4])[:4] == b[-4:]
        return PriKey(int.from_bytes(b[1:33]))


class PubKey:
    # Bitcoin public key is created via elliptic curve multiplication.

    def __init__(self, x: int, y: int) -> None:
        assert x >= 0
        assert x < pabtc.secp256k1.P
        assert y >= 0
        assert y < pabtc.secp256k1.P
        assert x != 0 or y != 0
        # The public key must be on the curve.
        _ = pabtc.secp256k1.Pt(pabtc.secp256k1.Fq(x), pabtc.secp256k1.Fq(y))
        self.x = x
        self.y = y

    def __eq__(self, other) -> bool:
        return all([
            self.x == other.x,
            self.y == other.y,
        ])

    def __repr__(self) -> str:
        return json.dumps(self.json())

    def hash(self) -> bytearray:
        # Get the hash160 of the public key.
        return pabtc.hash.hash160(self.sec())

    def json(self) -> dict:
        # Convert the public key to json representation.
        return {
            'x': f'{self.x:064x}',
            'y': f'{self.y:064x}'
        }

    def ec(self) -> pabtc.secp256k1.Pt:
        # Convert the public key to secp256k1 point.
        return pabtc.secp256k1.Pt(pabtc.secp256k1.Fq(self.x), pabtc.secp256k1.Fq(self.y))

    @classmethod
    def ec_decode(cls, data: pabtc.secp256k1.Pt) -> PubKey:
        # Convert the secp256k1 point to public key.
        return PubKey(data.x.n, data.y.n)

    def sec(self) -> bytearray:
        # Convert the public key to standards for efficient cryptography representation. Elsewhere, it is referred to
        # as the compressed format of the public key.
        r = bytearray()
        if self.y & 1 == 0:
            r.append(0x02)
        else:
            r.append(0x03)
        r.extend(self.x.to_bytes(32))
        return r

    @classmethod
    def sec_decode(cls, data: bytearray) -> PubKey:
        # Convert the standards for efficient cryptography representation to public key.
        assert len(data) in [33, 65]
        p = data[0]
        assert p in [0x02, 0x03, 0x04]
        x = int.from_bytes(data[1:33])
        if p == 0x04:
            assert len(data) == 65
            y = int.from_bytes(data[33:65])
        else:
            assert len(data) == 33
            y_x_y = x * x * x + pabtc.secp256k1.A.n * x + pabtc.secp256k1.B.n
            y = pow(y_x_y, (pabtc.secp256k1.P + 1) // 4, pabtc.secp256k1.P)
            if y & 1 != p - 2:
                y = -y % pabtc.secp256k1.P
        return PubKey(x, y)

    def tr(self, merkle: bytearray) -> PubKey:
        # Get the taproot output key corresponding to the internal public key and the taproot tree merkle root.
        return pabtc.secp256k1_taproot.tweak_pubkey(self, merkle)
