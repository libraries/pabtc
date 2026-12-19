import argparse
import random

import pabtc

# Over 900 bitcoin lie on the blockchain, waiting for whoever finds the right numbers. In 2015, in what became known as
# the Bitcoin puzzle (or the 1000 BTC puzzle), an unknown creator sent bitcoin to 256 addresses (160 of which still
# count) and deliberately made the keys easy: the key for puzzle #N is simply a number with N binary digits. The small
# ones fell within weeks. The creator then kept raising the prizes, and today #N holds about N/10 BTC. From puzzle #65
# onwards, every fifth puzzle has its public key in the open, making it far easier to crack. The rest can only be
# guessed, number by number: puzzle #71, the next one, has 2⁷⁰ keys to try. Everything here is read live from a Bitcoin
# node, and the odds are honest. Play for the thrill, not for a paycheck.
#
# See：https://puzzle.bumblebeam.org/


pabtc.config.current = pabtc.config.mainnet

parser = argparse.ArgumentParser()
parser.add_argument('--puzzle', type=int, default=71, help='Puzzle difficulty')
parser.add_argument('--puzzle-addr', type=str, default='1PWo3JeB9jrGwfHDNpdGK54CRas7fsVzXU', help='Puzzle address')
parser.add_argument('--wallet-addr', type=str, default='1Bkk8Qw2c4wVfaAPkrbmChGkkNiVqaB6op', help='Wallet address')
parser.add_argument('--number', type=int, default=0, help='')
args = parser.parse_args()

puzzle = args.puzzle
puzzle_range_begin = 2**(puzzle - 1)
puzzle_range_close = 2**puzzle - 1
puzzle_addr = args.puzzle_addr
puzzle_pubkey_hash = bytearray(pabtc.base58.decode(puzzle_addr)[1:21])


for i in range(1 << 256):
    if i > args.number and args.number != 0:
        break
    prikey = pabtc.secp256k1_key.PriKey(random.randint(puzzle_range_begin, puzzle_range_close))
    pubkey = prikey.pubkey()
    pubkey_hash = pubkey.hash()
    if pubkey_hash == puzzle_pubkey_hash:
        print(prikey.hex(), puzzle_addr)
        user = pabtc.wallet.Wallet(pabtc.wallet.Signerp2pkh(prikey))
        user.transfer_all(pabtc.address.into_script_pubkey(args.wallet_addr))
        break
