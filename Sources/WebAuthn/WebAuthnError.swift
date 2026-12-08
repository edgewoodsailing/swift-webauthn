//===----------------------------------------------------------------------===//
//
// This source file is part of the Swift WebAuthn open source project
//
// Copyright (c) 2022 the Swift WebAuthn project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

/// An error that occured preparing or processing WebAuthn-related requests.
@nonexhaustive
public enum WebAuthnError: Error, Hashable, Sendable {
    // MARK: Shared
    case attestedCredentialDataMissing
    case relyingPartyIDHashDoesNotMatch
    case userPresentFlagNotSet
    case invalidSignature

    // MARK: AttestationObject
    case userVerificationRequiredButFlagNotSet
    case attestationStatementMustBeEmpty
    case attestationVerificationNotSupported

    // MARK: WebAuthnManager
    case invalidUserID
    case unsupportedCredentialPublicKeyAlgorithm
    case credentialIDAlreadyExists
    case userVerifiedFlagNotSet
    case potentialReplayAttack
    case invalidAssertionCredentialType
    /// The credential's algorithm is not in the `allowedAlgorithms` passed to
    /// ``WebAuthnManager/finishAuthentication(credential:expectedChallenge:credentialPublicKey:credentialCurrentSignCount:requireUserVerification:allowedAlgorithms:)``.
    ///
    /// - Important: This is thrown before the assertion's signature is verified, so it does not show that the
    ///   caller holds the credential's private key. Treat it like any other failed authentication: do not use it
    ///   to start a flow that trusts the caller, such as replacing the credential.
    case credentialAlgorithmNotAllowed

    // MARK: ParsedAuthenticatorAttestationResponse
    case invalidAttestationObject
    case invalidAuthData
    case invalidFmt
    case missingAttStmt
    case attestationFormatNotSupported

    // MARK: ParsedCredentialCreationResponse
    case invalidCredentialCreationType
    case credentialRawIDTooLong

    // MARK: AuthenticatorData
    case authDataTooShort
    case attestedCredentialFlagNotSet
    case extensionDataMissing
    case leftOverBytesInAuthenticatorData
    case credentialIDTooLong
    case credentialIDTooShort
    case invalidPublicKeyLength

    // MARK: CredentialPublicKey
    case badPublicKeyBytes
    case invalidKeyType
    case invalidAlgorithm
    case invalidCurve
    case invalidXCoordinate
    case invalidYCoordinate
    case unsupportedCOSEAlgorithm
    case unsupportedCOSEAlgorithmForEC2PublicKey
    case invalidModulus
    /// The credential's RSA public key has a modulus shorter than 2048 bits.
    ///
    /// Thrown when the key is parsed, so a credential with such a key can neither be registered nor used to
    /// authenticate.
    case rsaModulusTooSmall
    case invalidExponent
    case unsupportedCOSEAlgorithmForRSAPublicKey
    /// The credential's AKP public key has no `pub` byte string, or one of the wrong length for its algorithm.
    case invalidAKPPublicKey
    /// The credential's AKP public key declares an algorithm that does not use an AKP key, or the other way round.
    case unsupportedCOSEAlgorithmForAKPPublicKey
    /// The credential's algorithm cannot be verified on this operating system version.
    ///
    /// On Apple platforms ML-DSA needs macOS 26, iOS 26, tvOS 26, watchOS 26 or visionOS 26. Other platforms have
    /// no such limit. Thrown when the key is parsed, so such a credential can neither be registered nor used to
    /// authenticate where it could not be verified.
    case algorithmUnavailableOnThisPlatform
    case unsupported
}
