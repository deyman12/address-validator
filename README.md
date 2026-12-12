# Address Validator

Validate and classify addresses across Bitcoin, Ethereum, Litecoin, Tron, Solana, XRP, Cosmos, Monero, and Zcash, with checksum verification wherever the format carries one.

Standard library only. Offline. No dependencies.

## Install

```bash
pip install git+https://github.com/deyman12/address-validator.git
```

## Usage

```bash
address-validator bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 \
  0x9858EfFD232B4033E47d90003D41EC34EcaEda94
```

## Notes

- EIP-55 mixed-case Ethereum addresses get full checksum verification; all-lowercase ones are valid but unchecksummed.
- Solana and Monero entries are format checks: those formats carry no checksum this tool verifies.

## License

MIT
