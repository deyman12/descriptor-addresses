# Descriptor Addresses

Derive watch-only addresses from pkh, wpkh, sh(wpkh), and tr output descriptors carrying an extended public key.

Standard library only. Offline. No dependencies.

## Install

```bash
pip install git+https://github.com/deyman12/descriptor-addresses.git
```

## Usage

```bash
descriptor-addresses "wpkh(zpub6rFR.../0/*)" --count 10
```

## Notes

- Verify the BIP380 checksum with Descriptor Toolkit first; this tool strips it.
- tr() treats the derived key as the output key. Standard wallet descriptors tweak an internal key first, so compare against your wallet before receiving.

## License

MIT
