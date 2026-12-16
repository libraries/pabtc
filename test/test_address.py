import pabtc


def test_p2pkh():
    pabtc.config.current = pabtc.config.mainnet
    pubkey_hash = pabtc.secp256k1_key.PriKey(1).pubkey().hash()
    addr = pabtc.address.p2pkh(pubkey_hash)
    assert addr == '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH'
    pubkey_hash = bytearray.fromhex('f587ce33cf12ff1dd4cf3b3f861b22785315335f')
    addr = pabtc.address.p2pkh(pubkey_hash)
    assert addr == '1PPFEvrSYyLBFBTqnDVujY15fLMg1i8H43'
    pabtc.config.current = pabtc.config.testnet
    pubkey_hash = pabtc.secp256k1_key.PriKey(1).pubkey().hash()
    addr = pabtc.address.p2pkh(pubkey_hash)
    assert addr == 'mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r'


def test_p2sh():
    # https://en.bitcoin.it/wiki/Pay_to_script_hash
    # https://mempool.space/tx/40eee3ae1760e3a8532263678cdf64569e6ad06abc133af64f735e52562bccc8
    pabtc.config.current = pabtc.config.mainnet
    pubkey = bytearray()
    pubkey.append(0x04)
    pubkey.extend(bytearray.fromhex('2f90074d7a5bf30c72cf3a8dfd1381bdbd30407010e878f3a11269d5f74a5878'))
    pubkey.extend(bytearray.fromhex('8505cdca22ea6eab7cfb40dc0e07aba200424ab0d79122a653ad0c7ec9896bdf'))
    redeem = bytearray()
    redeem.append(pabtc.opcode.op_1)
    redeem.extend(pabtc.opcode.op_pushdata(pubkey))
    redeem.append(pabtc.opcode.op_1)
    redeem.append(pabtc.opcode.op_checkmultisig)
    redeem_hash = pabtc.hash.hash160(redeem)
    addr = pabtc.address.p2sh(redeem_hash)
    assert addr == '3P14159f73E4gFr7JterCCQh9QjiTjiZrG'


def test_p2sh_p2ms():
    pabtc.config.current = pabtc.config.mainnet
    pubkey = [pabtc.secp256k1_key.PubKey.sec_decode(bytearray.fromhex(e)) for e in [
        '022afc20bf379bc96a2f4e9e63ffceb8652b2b6a097f63fbee6ecec2a49a48010e',
        '03a767c7221e9f15f870f1ad9311f5ab937d79fcaeee15bb2c722bca515581b4c0',
    ]]
    addr = pabtc.address.p2sh_p2ms(1, pubkey)
    assert addr == '3CK4fEwbMP7heJarmU4eqA3sMbVJyEnU3V'
    pabtc.config.current = pabtc.config.develop
    pubkey = [pabtc.secp256k1_key.PubKey.sec_decode(bytearray.fromhex(e)) for e in [
        '03150176a55b6d77eec5740c1f87f434cf416d5bbde1704bd816288a4466afb7bb',
        '02c3b2d3baf90e559346895b43253407fbb345c146910837b61f301f4c9a7edfe5',
        '02c6e3e94f7ff77457da9e76cf0779ca7c1e8575db064a2ea55400e6a9d8190225',
    ]]
    addr = pabtc.address.p2sh_p2ms(2, pubkey)
    assert addr == '2MyxShnGQ5NifGb8CHYrtmzosRySxZ9pZo5'


def test_p2sh_p2wpkh():
    pabtc.config.current = pabtc.config.mainnet
    pubkey_hash = pabtc.secp256k1_key.PriKey(1).pubkey().hash()
    addr = pabtc.address.p2sh_p2wpkh(pubkey_hash)
    assert addr == '3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN'
    pabtc.config.current = pabtc.config.testnet
    pubkey_hash = pabtc.secp256k1_key.PriKey(1).pubkey().hash()
    addr = pabtc.address.p2sh_p2wpkh(pubkey_hash)
    assert addr == '2NAUYAHhujozruyzpsFRP63mbrdaU5wnEpN'


def test_p2sh_p2wsh():
    pabtc.config.current = pabtc.config.mainnet
    redeem_hash = bytearray.fromhex('973cfd44e60501c38320ab1105fb3ee3916d2952702e3c8cb4cbb7056aa6b47f')
    addr = pabtc.address.p2sh_p2wsh(redeem_hash)
    assert addr == '356yCBhiW9tqg5iiPDhEZ8f8t3JfqkEihA'


def test_p2wpkh():
    pabtc.config.current = pabtc.config.mainnet
    pubkey_hash = pabtc.secp256k1_key.PriKey(1).pubkey().hash()
    addr = pabtc.address.p2wpkh(pubkey_hash)
    assert addr == 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'
    pubkey_hash = bytearray.fromhex('841b80d2cc75f5345c482af96294d04fdd66b2b7')
    addr = pabtc.address.p2wpkh(pubkey_hash)
    assert addr == 'bc1qssdcp5kvwh6nghzg9tuk99xsflwkdv4hgvq58q'
    pabtc.config.current = pabtc.config.testnet
    pubkey_hash = pabtc.secp256k1_key.PriKey(1).pubkey().hash()
    addr = pabtc.address.p2wpkh(pubkey_hash)
    assert addr == 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx'


def test_p2wsh():
    pabtc.config.current = pabtc.config.mainnet
    redeem = pabtc.script.ScriptPubKey.p2ms(2, [pabtc.secp256k1_key.PubKey.sec_decode(bytearray.fromhex(e)) for e in [
        '03848e308569b644372a5eb26665f1a8c34ca393c130b376db2fae75c43500013c',
        '03cec1ee615c17e06d4f4b0a08617dffb8e568936bdff18fb057832a58ad4d1b75',
        '03eed7ae80c34d70f5ba93f93965f69f3c691da0f4607f242f4fd6c7a48789233e',
    ]])
    redeem_hash = pabtc.hash.sha256(redeem)
    assert redeem_hash.hex() == '65f91a53cb7120057db3d378bd0f7d944167d43a7dcbff15d6afc4823f1d3ed3'
    addr = pabtc.address.p2wsh(redeem_hash)
    assert addr == 'bc1qvhu3557twysq2ldn6dut6rmaj3qk04p60h9l79wk4lzgy0ca8mfsnffz65'


def test_p2wsh_p2ms():
    pabtc.config.current = pabtc.config.mainnet
    pubkey = [pabtc.secp256k1_key.PubKey.sec_decode(bytearray.fromhex(e)) for e in [
        '03848e308569b644372a5eb26665f1a8c34ca393c130b376db2fae75c43500013c',
        '03cec1ee615c17e06d4f4b0a08617dffb8e568936bdff18fb057832a58ad4d1b75',
        '03eed7ae80c34d70f5ba93f93965f69f3c691da0f4607f242f4fd6c7a48789233e',
    ]]
    addr = pabtc.address.p2wsh_p2ms(2, pubkey)
    assert addr == 'bc1qvhu3557twysq2ldn6dut6rmaj3qk04p60h9l79wk4lzgy0ca8mfsnffz65'


def test_p2tr():
    pabtc.config.current = pabtc.config.mainnet
    prikey = pabtc.secp256k1_key.PriKey(1)
    pubkey = prikey.pubkey()
    pubkey_p2tr = bytearray(pubkey.tr(bytearray()).x.to_bytes(32))
    addr = pabtc.address.p2tr(pubkey_p2tr)
    assert addr == 'bc1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6lm87hf5sspknck9'
    pabtc.config.current = pabtc.config.testnet
    addr = pabtc.address.p2tr(pubkey_p2tr)
    assert addr == 'tb1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6lm87hf5ssk79hv2'


def test_p2mr():
    # From https://github.com/bitcoin/bips/blob/master/bip-0360/ref-impl/common/tests/data/p2mr_construction.json
    pabtc.config.current = pabtc.config.mainnet

    # Case: p2mr_single_leaf_script_tree
    l0 = pabtc.script.TapLeaf(bytearray.fromhex('20b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007ac'))
    root = l0.hash
    assert pabtc.address.p2mr(root) == 'bc1zc5jhzjnlf8pg4mdmhfuvqpvnr2quyd9j7mye5uly6psg9twghu4ssr0v9k'

    # Case: p2mr_two_leaf_same_version
    l0 = pabtc.script.TapLeaf(bytearray.fromhex('2044b178d64c32c4a05cc4f4d1407268f764c940d20ce97abfd44db5c3592b72fdac'))
    l1 = pabtc.script.TapLeaf(bytearray.fromhex('07546170726f6f74'))
    root = pabtc.script.TapBranch(l0, l1).hash
    assert pabtc.address.p2mr(root) == 'bc1z4vtegvwz35ak37me39tl4a2f045u3q7xlv0pek0czjpas7avjrxqz20g2y'

    # Case: p2mr_three_leaf_complex
    l0 = pabtc.script.TapLeaf(bytearray.fromhex('2072ea6adcf1d371dea8fba1035a09f3d24ed5a059799bae114084130ee5898e69ac'))
    l1 = pabtc.script.TapLeaf(bytearray.fromhex('202352d137f2f3ab38d1eaa976758873377fa5ebb817372c71e2c542313d4abda8ac'))
    l2 = pabtc.script.TapLeaf(bytearray.fromhex('207337c0dd4253cb86f2c43a2351aadd82cccb12a172cd120452b9bb8324f2186aac'))
    root = pabtc.script.TapBranch(l0, pabtc.script.TapBranch(l1, l2)).hash
    assert pabtc.address.p2mr(root) == 'bc1zej7kd3hhar76k3an5jr0t8fgyc47s4lnp4rh8uk4afrlwasuur3qzgewqq'

    # Case: p2mr_three_leaf_alternative
    l0 = pabtc.script.TapLeaf(bytearray.fromhex('2071981521ad9fc9036687364118fb6ccd2035b96a423c59c5430e98310a11abe2ac'))
    l1 = pabtc.script.TapLeaf(bytearray.fromhex('20d5094d2dbe9b76e2c245a2b89b6006888952e2faa6a149ae318d69e520617748ac'))
    l2 = pabtc.script.TapLeaf(bytearray.fromhex('20c440b462ad48c7a77f94cd4532d8f2119dcebbd7c9764557e62726419b08ad4cac'))
    root = pabtc.script.TapBranch(l0, pabtc.script.TapBranch(l1, l2)).hash
    assert pabtc.address.p2mr(root) == 'bc1z9a4jc5uhkmtgegvwpx3lq5tpv68layaf3pvz64wx7paatvejnhhsv52lcv'


def test_script_pubkey():
    pabtc.config.current = pabtc.config.mainnet
    for script_pubkey, addr in zip([bytearray.fromhex(e) for e in [
        '76a91455ae51684c43435da751ac8d2173b2652eb6410588ac',
        'a914748284390f9e263a4b766a75d0633c50426eb87587',
        'a9146d3ed4cf55dc6752a12d3091d436ef8f0f982ff887',
        'a914257014cec2f75c19367b2a6a0e08b9f304108e3b87',
        '0014841b80d2cc75f5345c482af96294d04fdd66b2b7',
        '002065f91a53cb7120057db3d378bd0f7d944167d43a7dcbff15d6afc4823f1d3ed3',
        '51200f0c8db753acbd17343a39c2f3f4e35e4be6da749f9e35137ab220e7b238a667',
    ]], [
        '18p3G8gQ3oKy4U9EqnWs7UZswdqAMhE3r8',
        '3CK4fEwbMP7heJarmU4eqA3sMbVJyEnU3V',
        '3Beer3irc1vgs76ENA4coqsEQpGZeM5CTd',
        '356yCBhiW9tqg5iiPDhEZ8f8t3JfqkEihA',
        'bc1qssdcp5kvwh6nghzg9tuk99xsflwkdv4hgvq58q',
        'bc1qvhu3557twysq2ldn6dut6rmaj3qk04p60h9l79wk4lzgy0ca8mfsnffz65',
        'bc1ppuxgmd6n4j73wdp688p08a8rte97dkn5n70r2ym6kgsw0v3c5ensrytduf',
    ]):
        assert pabtc.address.from_script_pubkey(script_pubkey) == addr
        assert pabtc.address.into_script_pubkey(addr) == script_pubkey
