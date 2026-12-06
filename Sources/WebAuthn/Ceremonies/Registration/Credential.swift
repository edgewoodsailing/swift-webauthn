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

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

/// After a successful registration ceremony we pass this data back to the relying party. It contains all needed
/// information about a WebAuthn credential for storage in e.g. a database.
public struct Credential: Sendable {
    /// Value will always be ``CredentialType/publicKey`` (for now)
    public let type: CredentialType

    /// base64 encoded String of the credential ID bytes
    public let id: String

    /// The public key for this certificate
    public let publicKey: [UInt8]

    /// The COSE algorithm of ``publicKey``, which the credential signs assertions with.
    ///
    /// Store it alongside the public key if you want to show users which kind of key a passkey uses, or to apply
    /// a different policy to different algorithms, for example while moving accounts to post-quantum credentials.
    ///
    /// - Important: Like ``publicKey`` itself, this is what the registering client declared: only the `none`
    ///   attestation format is verified, so nothing proves which authenticator created the key. For privilege
    ///   decisions, use ``VerifiedAuthentication/algorithm``, which is backed by a verified signature.
    public let algorithm: COSEAlgorithmIdentifier

    /// How often the authenticator says the credential was used
    /// If this is not implemented by the authenticator this value will always be zero.
    public let signCount: UInt32

    /// Wether the public key is allowed to be backed up.
    /// If a public key is considered backup eligible it is referred to as a multi-device credential (the
    /// opposite being single-device credential)
    public let backupEligible: Bool

    /// If the public key is currently backed up (using another authenticator than the one that generated
    /// the credential)
    public let isBackedUp: Bool

    // MARK: Optional content

    public let attestationObject: AttestationObject

    public let attestationClientDataJSON: CollectedClientData

    /// The Authenticator Attestation Globally Unique Identifier (AAGUID) from the attestation object.
    /// Returns nil if attested credential data is not present.
    /// - SeeAlso: [WebAuthn Level 3 Editor's Draft §6.5.1. Attested Credential Data](https://w3c.github.io/webauthn/#sctn-attested-credential-data)
    public var aaguid: AAGUID? {
        attestationObject.aaguid
    }
}
