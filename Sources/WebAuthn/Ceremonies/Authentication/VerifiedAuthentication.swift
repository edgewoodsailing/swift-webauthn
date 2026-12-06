//===----------------------------------------------------------------------===//
//
// This source file is part of the Swift WebAuthn open source project
//
// Copyright (c) 2023 the Swift WebAuthn project authors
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

/// On successful authentication, this structure contains a summary of the authentication flow
public struct VerifiedAuthentication: Sendable {
    public struct CredentialDeviceType: UnreferencedStringEnumeration, Sendable {
        public var rawValue: String
        public init(_ rawValue: String) {
            self.rawValue = rawValue
        }

        public static let singleDevice: Self = "single_device"
        public static let multiDevice: Self = "multi_device"
    }

    /// The credential id associated with the public key
    public let credentialID: URLEncodedBase64
    /// The updated sign count after the authentication ceremony
    public let newSignCount: UInt32
    /// Whether the authenticator is a single- or multi-device authenticator. This value is determined after
    /// registration and will not change afterwards.
    public let credentialDeviceType: CredentialDeviceType
    /// Whether the authenticator is known to be backed up currently
    public let credentialBackedUp: Bool
    /// The COSE algorithm the assertion was verified with, taken from the stored credential public key.
    ///
    /// Recording it in the session lets a Relying Party tie privileges to how the session was established, for
    /// example by requiring a session established with a post-quantum key before allowing administrative actions.
    ///
    /// This is the value to base such decisions on: it is only returned after the assertion's signature has been
    /// verified with the stored public key, using this algorithm. Gating privileges on it still depends on the
    /// Relying Party controlling which credentials can be enrolled for privileged accounts.
    public let algorithm: COSEAlgorithmIdentifier
}
