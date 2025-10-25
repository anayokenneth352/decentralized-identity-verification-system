# Decentralized Identity Verification System

A decentralized identity management platform built with Clarity smart contracts that allows users to own and control their digital identity without reliance on centralized authorities.

## Overview

This system enables users to create and manage their decentralized identities on the Stacks blockchain. Organizations can verify identities using on-chain attestations, reducing fraud and onboarding friction for web3 applications.

## Features

- **Self-Sovereign Identity**: Users maintain complete control over their identity data
- **Cryptographic Proofs**: Secure identity verification using cryptographic attestations
- **Transparent Verification**: All verification actions are recorded on-chain
- **Decentralized Trust**: No single authority controls the verification process
- **Privacy-Preserving**: Selective disclosure of identity attributes

## Smart Contracts

### 1. Identity Registry (`identity-registry.clar`)

The identity registry contract manages the core identity records. It stores verified decentralized identities, including cryptographic proofs and KYC metadata issued by trusted validators.

**Key Functions:**
- Register new identities
- Update identity metadata
- Revoke compromised identities
- Query identity status and information

### 2. Attestation Verifier (`attestation-verifier.clar`)

The attestation verifier contract validates third-party attestations to confirm identity authenticity. It maintains a transparent record of all verification actions.

**Key Functions:**
- Issue attestations from authorized verifiers
- Validate attestations against identity records
- Track attestation history
- Manage verifier permissions

## Getting Started

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) - Clarity smart contract development tool
- Node.js and npm (for testing)

### Installation

```bash
# Clone the repository
git clone <repository-url>

# Navigate to the project directory
cd decentralized-identity-verification-system

# Install dependencies
npm install
```

### Testing

```bash
# Run all tests
npm test

# Check contract syntax
clarinet check
```

## Architecture

The system consists of two main smart contracts that work together:

1. **Identity Registry**: Acts as the authoritative source for identity records
2. **Attestation Verifier**: Provides the verification layer for identity claims

## Use Cases

- **KYC/AML Compliance**: Organizations can verify user identities without storing sensitive data
- **Age Verification**: Prove age requirements without revealing exact birth date
- **Credential Verification**: Validate professional credentials and certifications
- **Access Control**: Grant permissions based on verified identity attributes
- **Fraud Prevention**: Reduce identity theft and impersonation in web3 applications

## Security Considerations

- Identity records are immutable once created
- Only authorized verifiers can issue attestations
- Users can revoke their own identities if compromised
- All state changes are auditable on-chain

## Contributing

Contributions are welcome! Please feel free to submit pull requests or open issues for bugs and feature requests.

## License

MIT License

## Contact

For questions or support, please open an issue in this repository.
