import pabtc.secp256k1
import pabtc.secp256k1_key
import pabtc.secp256k1_schnorr


def tweak_fr(prikey: pabtc.secp256k1.Fr, merkle: bytearray) -> pabtc.secp256k1.Fr:
    # Compute the secret key for a tweaked public key.
    assert len(merkle) in [0x00, 0x20]
    origin_prikey = pabtc.secp256k1_schnorr.prikey_implicit(prikey)
    origin_pubkey = pabtc.secp256k1.G * prikey
    adjust_prikey_byte = pabtc.secp256k1_schnorr.hash('TapTweak', bytearray(origin_pubkey.x.n.to_bytes(32)) + merkle)
    adjust_prikey = pabtc.secp256k1.Fr(int.from_bytes(adjust_prikey_byte))
    output_prikey = origin_prikey + adjust_prikey
    return output_prikey


def tweak_pt(pubkey: pabtc.secp256k1.Pt, merkle: bytearray) -> pabtc.secp256k1.Pt:
    # Taproot. See https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki
    # Taproot requires that the y coordinate of the public key is even.
    assert len(merkle) in [0x00, 0x20]
    origin_pubkey = pabtc.secp256k1_schnorr.pubkey_implicit(pubkey)
    adjust_prikey_byte = pabtc.secp256k1_schnorr.hash('TapTweak', bytearray(origin_pubkey.x.n.to_bytes(32)) + merkle)
    adjust_prikey = pabtc.secp256k1.Fr(int.from_bytes(adjust_prikey_byte))
    adjust_pubkey = pabtc.secp256k1.G * adjust_prikey
    output_pubkey = origin_pubkey + adjust_pubkey
    return output_pubkey


def tweak_prikey(prikey: pabtc.secp256k1_key.PriKey, merkle: bytearray) -> pabtc.secp256k1_key.PriKey:
    # Compute the secret key for a tweaked public key.
    return pabtc.secp256k1_key.PriKey.ec_decode(tweak_fr(prikey.ec(), merkle))


def tweak_pubkey(pubkey: pabtc.secp256k1_key.PubKey, merkle: bytearray) -> pabtc.secp256k1_key.PubKey:
    # Compute the public key for a tweaked public key.
    return pabtc.secp256k1_key.PubKey.ec_decode(tweak_pt(pubkey.ec(), merkle))
