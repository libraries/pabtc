import pabtc.hash
import pabtc.opcode
import pabtc.secp256k1_key


class ScriptPubKey:
    # The Script pubkey is the locking code for an output. It's made up of script, which is a mini programming language
    # that allows you to place different types of locks on your outputs.

    @classmethod
    def p2pk(cls, pubkey: pabtc.secp256k1_key.PubKey) -> bytearray:
        data = bytearray()
        data.extend(pabtc.opcode.op_pushdata(pubkey.sec()))
        data.append(pabtc.opcode.op_checksig)
        return data

    @classmethod
    def p2pkh(cls, pubkey_hash: bytearray) -> bytearray:
        assert len(pubkey_hash) == 20
        data = bytearray()
        data.append(pabtc.opcode.op_dup)
        data.append(pabtc.opcode.op_hash160)
        data.extend(pabtc.opcode.op_pushdata(pubkey_hash))
        data.append(pabtc.opcode.op_equalverify)
        data.append(pabtc.opcode.op_checksig)
        return data

    @classmethod
    def p2ms(cls, m: int, pubkey: list[pabtc.secp256k1_key.PubKey]) -> bytearray:
        assert 1 <= m <= 16
        assert 1 <= len(pubkey) <= 16
        assert m <= len(pubkey)
        data = bytearray()
        data.append(pabtc.opcode.op_n(m))
        for e in pubkey:
            data.extend(pabtc.opcode.op_pushdata(e.sec()))
        data.append(pabtc.opcode.op_n(len(pubkey)))
        data.append(pabtc.opcode.op_checkmultisig)
        return data

    @classmethod
    def p2sh(cls, redeem_hash: bytearray) -> bytearray:
        assert len(redeem_hash) == 20
        data = bytearray()
        data.append(pabtc.opcode.op_hash160)
        data.extend(pabtc.opcode.op_pushdata(redeem_hash))
        data.append(pabtc.opcode.op_equal)
        return data

    @classmethod
    def p2sh_p2ms(cls, m: int, pubkey: list[pabtc.secp256k1_key.PubKey]) -> bytearray:
        redeem = cls.p2ms(m, pubkey)
        redeem_hash = pabtc.hash.hash160(redeem)
        return cls.p2sh(redeem_hash)

    @classmethod
    def p2sh_p2wpkh(cls, pubkey_hash: bytearray) -> bytearray:
        assert len(pubkey_hash) == 20
        redeem = cls.p2wpkh(pubkey_hash)
        redeem_hash = pabtc.hash.hash160(redeem)
        return cls.p2sh(redeem_hash)

    @classmethod
    def p2sh_p2wsh(cls, redeem_hash: bytearray) -> bytearray:
        assert len(redeem_hash) == 32
        redeem = cls.p2wsh(redeem_hash)
        redeem_hash = pabtc.hash.hash160(redeem)
        return cls.p2sh(redeem_hash)

    @classmethod
    def p2wpkh(cls, pubkey_hash: bytearray) -> bytearray:
        assert len(pubkey_hash) == 20
        data = bytearray()
        data.append(pabtc.opcode.op_0)
        data.extend(pabtc.opcode.op_pushdata(pubkey_hash))
        return data

    @classmethod
    def p2wsh(cls, redeem_hash: bytearray) -> bytearray:
        # The script hash within a p2wsh is a single sha-256. It is not a double sha-256 hash (i.e. hash256) as is
        # commonly used everywhere else in bitcoin, nor is it the hash160 of a script like in p2sh.
        assert len(redeem_hash) == 32
        data = bytearray()
        data.append(pabtc.opcode.op_0)
        data.extend(pabtc.opcode.op_pushdata(redeem_hash))
        return data

    @classmethod
    def p2wsh_p2ms(cls, m: int, pubkey: list[pabtc.secp256k1_key.PubKey]) -> bytearray:
        redeem = cls.p2ms(m, pubkey)
        redeem_hash = pabtc.hash.sha256(redeem)
        return cls.p2wsh(redeem_hash)

    @classmethod
    def p2tr(cls, root: bytearray) -> bytearray:
        assert len(root) == 32
        data = bytearray()
        data.append(pabtc.opcode.op_1)
        data.extend(pabtc.opcode.op_pushdata(root))
        return data

    @classmethod
    def p2mr(cls, root: bytearray) -> bytearray:
        assert len(root) == 32
        data = bytearray()
        data.append(pabtc.opcode.op_2)
        data.extend(pabtc.opcode.op_pushdata(root))
        return data


class ScriptSig:
    # A script sig provides the unlocking code for a previous output. Each output in a transaction has a locking code
    # placed on it. So when you come to select one as an input in a future transaction, you need to supply an unlocking
    # code so that it can be spent. This locking/unlocking code uses a mini-programming language called script.

    @classmethod
    def p2pk(cls, sig: bytearray) -> bytearray:
        data = bytearray()
        data.extend(pabtc.opcode.op_pushdata(sig))
        return data

    @classmethod
    def p2pkh(cls, sig: bytearray, pubkey: pabtc.secp256k1_key.PubKey) -> bytearray:
        data = bytearray()
        data.extend(pabtc.opcode.op_pushdata(sig))
        data.extend(pabtc.opcode.op_pushdata(pubkey.sec()))
        return data

    @classmethod
    def p2ms(cls, sig: list[bytearray]) -> bytearray:
        assert len(sig) <= 16
        data = bytearray()
        # Due to a bug in the original bitcoin implementation, an extra op_0 is required.
        data.append(pabtc.opcode.op_0)
        for e in sig:
            data.extend(pabtc.opcode.op_pushdata(e))
        return data

    @classmethod
    def p2sh(cls, script: bytearray, redeem: bytearray) -> bytearray:
        data = bytearray()
        # Script is the unlocking code required to unlock the upcoming redeem script.
        data.extend(script)
        data.extend(pabtc.opcode.op_pushdata(redeem))
        return data

    @classmethod
    def p2sh_p2ms(cls, sig: list[bytearray], m: int, pubkey: list[pabtc.secp256k1_key.PubKey]) -> bytearray:
        assert len(sig) == m
        script = cls.p2ms(sig)
        redeem = ScriptPubKey.p2ms(m, pubkey)
        return cls.p2sh(script, redeem)

    @classmethod
    def p2sh_p2wpkh(cls, pubkey_hash: bytearray) -> bytearray:
        assert len(pubkey_hash) == 20
        script = bytearray()
        redeem = ScriptPubKey.p2wpkh(pubkey_hash)
        return cls.p2sh(script, redeem)

    @classmethod
    def p2sh_p2wsh(cls, redeem_hash: bytearray) -> bytearray:
        assert len(redeem_hash) == 32
        script = bytearray()
        redeem = ScriptPubKey.p2wsh(redeem_hash)
        return cls.p2sh(script, redeem)


class TapBranch:
    def __init__(self, l: TapBranch | TapLeaf, r: TapBranch | TapLeaf) -> None:
        self.l = l
        self.r = r
        self.hash = pabtc.hash.tagged('TapBranch', bytearray().join(sorted([l.hash, r.hash])))


class TapLeaf:
    def __init__(self, script: bytearray) -> None:
        self.script = script
        data = bytearray()
        # Leaf version: currently, only 0xc0 is defined.
        data.append(0xc0)
        data.extend(pabtc.compact_size.encode(len(script)))
        data.extend(script)
        self.hash = pabtc.hash.tagged('TapLeaf', data)


class TapScript:
    # The custom locking scripts inside p2tr use a slightly modified version of script.

    @classmethod
    def p2pk(cls, pubkey: pabtc.secp256k1_key.PubKey) -> bytearray:
        data = bytearray()
        data.extend(pabtc.opcode.op_pushdata(bytearray(pubkey.x.to_bytes(32))))
        data.append(pabtc.opcode.op_checksig)
        return data

    @classmethod
    def p2ms(cls, m: int, pubkey: list[pabtc.secp256k1_key.PubKey]) -> bytearray:
        assert 1 <= len(pubkey) <= 16
        assert 1 <= m <= 16
        assert m <= len(pubkey)
        data = bytearray()
        data.extend(pabtc.opcode.op_pushdata(bytearray(pubkey[0].x.to_bytes(32))))
        data.append(pabtc.opcode.op_checksig)
        for e in pubkey[1:]:
            data.extend(pabtc.opcode.op_pushdata(bytearray(e.x.to_bytes(32))))
            data.append(pabtc.opcode.op_checksigadd)
        data.append(pabtc.opcode.op_n(m))
        data.append(pabtc.opcode.op_equal)
        return data
