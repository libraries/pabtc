import pabtc


def test_hash160():
    hash = pabtc.hash.hash160(bytearray([0, 1, 2, 3]))
    assert hash.hex() == '3c3fa3d4adcaf8f52d5b1843975e122548269937'
