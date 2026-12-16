import pabtc.base58
import pabtc.bech32
import pabtc.config
import pabtc.hash
import pabtc.opcode
import pabtc.script


def from_script_pubkey(script_pubkey: bytearray) -> str:
    # Determine the type of address from the given script_pubkey and return the corresponding address string.
    if len(script_pubkey) == 25 and all([
        script_pubkey[0x00] == pabtc.opcode.op_dup,
        script_pubkey[0x01] == pabtc.opcode.op_hash160,
        script_pubkey[0x02] == pabtc.opcode.op_data_20,
        script_pubkey[0x17] == pabtc.opcode.op_equalverify,
        script_pubkey[0x18] == pabtc.opcode.op_checksig,
    ]):
        return p2pkh(script_pubkey[0x03:0x17])
    if len(script_pubkey) == 23 and all([
        script_pubkey[0x00] == pabtc.opcode.op_hash160,
        script_pubkey[0x01] == pabtc.opcode.op_data_20,
        script_pubkey[0x16] == pabtc.opcode.op_equal,
    ]):
        return p2sh(script_pubkey[0x02:0x16])
    if len(script_pubkey) == 22 and all([
        script_pubkey[0x00] == pabtc.opcode.op_0,
        script_pubkey[0x01] == pabtc.opcode.op_data_20,
    ]):
        return p2wpkh(script_pubkey[0x02:0x16])
    if len(script_pubkey) == 34 and all([
        script_pubkey[0x00] == pabtc.opcode.op_0,
        script_pubkey[0x01] == pabtc.opcode.op_data_32,
    ]):
        return p2wsh(script_pubkey[0x02:0x22])
    if len(script_pubkey) == 34 and all([
        script_pubkey[0x00] == pabtc.opcode.op_1,
        script_pubkey[0x01] == pabtc.opcode.op_data_32,
    ]):
        return p2tr(script_pubkey[0x02:0x22])
    if len(script_pubkey) == 34 and all([
        script_pubkey[0x00] == pabtc.opcode.op_2,
        script_pubkey[0x01] == pabtc.opcode.op_data_32,
    ]):
        return p2mr(script_pubkey[0x02:0x22])
    raise Exception('unreachable')


def into_script_pubkey(address: str) -> bytearray:
    # Determine the type of address from the given address string and return the corresponding script_pubkey.
    if address.startswith(pabtc.config.current.prefix.bech32):
        if address[len(pabtc.config.current.prefix.bech32) + 1] == 'q':
            data = pabtc.bech32.decode_segwit_addr(pabtc.config.current.prefix.bech32, 0, address)
            if len(data) == 20:
                return pabtc.script.ScriptPubKey.p2wpkh(data)
            if len(data) == 32:
                return pabtc.script.ScriptPubKey.p2wsh(data)
        if address[len(pabtc.config.current.prefix.bech32) + 1] == 'p':
            data = pabtc.bech32.decode_segwit_addr(pabtc.config.current.prefix.bech32, 1, address)
            return pabtc.script.ScriptPubKey.p2tr(data)
        if address[len(pabtc.config.current.prefix.bech32) + 1] == 'z':
            data = pabtc.bech32.decode_segwit_addr(pabtc.config.current.prefix.bech32, 2, address)
            return pabtc.script.ScriptPubKey.p2mr(data)
    data = pabtc.base58.decode(address)
    assert len(data) == 25
    if data[0] == pabtc.config.current.prefix.base58.p2pkh:
        assert pabtc.hash.hash256(data[0x00:0x15])[:4] == data[0x15:0x19]
        return pabtc.script.ScriptPubKey.p2pkh(data[0x01:0x15])
    if data[0] == pabtc.config.current.prefix.base58.p2sh:
        assert pabtc.hash.hash256(data[0x00:0x15])[:4] == data[0x15:0x19]
        return pabtc.script.ScriptPubKey.p2sh(data[0x01:0x15])
    raise Exception('unreachable')


def p2pkh(pubkey_hash: bytearray) -> str:
    # Generate a P2PKH address from the given public key hash.
    assert len(pubkey_hash) == 20
    data = bytearray([pabtc.config.current.prefix.base58.p2pkh]) + pubkey_hash
    chk4 = pabtc.hash.hash256(data)[:4]
    return pabtc.base58.encode(data + chk4)


def p2sh(redeem_hash: bytearray) -> str:
    # Generate a P2SH address from the given redeem script hash.
    assert len(redeem_hash) == 20
    data = bytearray([pabtc.config.current.prefix.base58.p2sh]) + redeem_hash
    chk4 = pabtc.hash.hash256(data)[:4]
    return pabtc.base58.encode(data + chk4)


def p2sh_p2ms(m: int, pubkey: list[pabtc.secp256k1_key.PubKey]) -> str:
    # Generate a P2SH-P2MS address from the given m-of-n multisig public keys.
    redeem = pabtc.script.ScriptPubKey.p2ms(m, pubkey)
    redeem_hash = pabtc.hash.hash160(redeem)
    return p2sh(redeem_hash)


def p2sh_p2wpkh(pubkey_hash: bytearray) -> str:
    # Generate a P2SH-P2WPKH address from the given public key hash.
    assert len(pubkey_hash) == 20
    redeem = pabtc.script.ScriptPubKey.p2wpkh(pubkey_hash)
    redeem_hash = pabtc.hash.hash160(redeem)
    return p2sh(redeem_hash)


def p2sh_p2wsh(redeem_hash: bytearray) -> str:
    # Generate a P2SH-P2WSH address from the given redeem script hash.
    assert len(redeem_hash) == 32
    redeem = pabtc.script.ScriptPubKey.p2wsh(redeem_hash)
    redeem_hash = pabtc.hash.hash160(redeem)
    return p2sh(redeem_hash)


def p2wpkh(pubkey_hash: bytearray) -> str:
    # Generate a P2WPKH address from the given public key hash.
    assert len(pubkey_hash) == 20
    return pabtc.bech32.encode_segwit_addr(pabtc.config.current.prefix.bech32, 0, pubkey_hash)


def p2wsh(redeem_hash: bytearray) -> str:
    # Generate a P2WSH address from the given redeem script hash.
    assert len(redeem_hash) == 32
    return pabtc.bech32.encode_segwit_addr(pabtc.config.current.prefix.bech32, 0, redeem_hash)


def p2wsh_p2ms(m: int, pubkey: list[pabtc.secp256k1_key.PubKey]) -> str:
    # Generate a P2WSH-P2MS address from the given m-of-n multisig public keys.
    redeem = pabtc.script.ScriptPubKey.p2ms(m, pubkey)
    redeem_hash = pabtc.hash.sha256(redeem)
    return p2wsh(redeem_hash)


def p2tr(root: bytearray) -> str:
    # Generate a P2TR address from the given Taproot output key.
    assert len(root) == 32
    return pabtc.bech32.encode_segwit_addr(pabtc.config.current.prefix.bech32, 1, root)


def p2mr(root: bytearray) -> str:
    # Generate a P2MR address from the given Merkle root.
    assert len(root) == 32
    return pabtc.bech32.encode_segwit_addr(pabtc.config.current.prefix.bech32, 2, root)
