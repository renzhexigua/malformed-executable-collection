# Malformed Executable Collection

A collection of malformed executable files, including PE and ELF binaries with structural anomalies.

## ⚠️ Security Warning

**WARNING: This repository contains samples collected during daily analysis. Some samples may be malicious software (malware/viruses). Please use with extreme caution.**

- **DO NOT** execute these files on production systems
- **DO NOT** run these files without proper isolation
- Use virtual machines or isolated environments for analysis
- Always verify file hashes before use
- These samples are for research and educational purposes only

## Description

This repository contains executable files with structural anomalies that cause issues with certain verification tools:

- **Signed PE files** that pass Windows signature verification but fail `relic verify` due to non-standard PE structure
- **Unsigned executables** with structural anomalies
- **ELF files** with format exceptions (future additions)

All samples are renamed using their SHA256 hash for identification and deduplication.

## Sample Index

Detailed annotations for each sample, including anomaly descriptions, context, and file hashes, can be found in [SAMPLES.md](SAMPLES.md).

## Git LFS

This repository uses [Git LFS](https://git-lfs.github.com/) to manage binary sample files. All SHA256-named executable files are automatically tracked via Git LFS to keep the repository size manageable.

### Setup

If you're cloning this repository, ensure Git LFS is installed:

```bash
git lfs install
git clone <repository-url>
```

Git LFS will automatically download the actual binary files when you check out the repository.

### File Tracking

All sample files (SHA256-named executables) in the `PE/` and `ELF/` directories are tracked via Git LFS. The configuration is defined in `.gitattributes`.

### Analysis

These samples are useful for:
- Testing PE/ELF parsers and verification tools
- Research on executable format anomalies
- Understanding how malformed structures affect different tools
- Developing robust binary analysis tools

## Tools Mentioned

- **relic verify**: A tool that performs stricter PE structure validation than standard Windows signature verification
- **Windows signature verification**: Standard Windows tools that may pass these files despite structural issues

## Contributing

When contributing samples:
1. Ensure files are renamed using SHA256
2. Place files in the correct directory structure
3. Files will be automatically tracked via Git LFS (configured in `.gitattributes`)
4. Add an entry to [SAMPLES.md](SAMPLES.md) with annotation details (anomaly description, context, hash, etc.)
5. Add analysis notes if available
6. Follow security best practices

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Disclaimer

This repository is for educational and research purposes only. The maintainers are not responsible for any misuse of these samples. Use at your own risk.
