//===----------------------------------------------------------------------===//
//
// This source file is part of the Swift WebAuthn open source project
//
// Copyright (c) 2026 the Swift WebAuthn project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import Testing

@testable import WebAuthn

#if canImport(FoundationEssentials)
import FoundationEssentials
#else
import Foundation
#endif

/// Checks that each RSA algorithm is verified with its own digest, against signatures this library didn't produce.
///
/// The vectors were made with OpenSSL 4.1.0 from `TestRSAKeyPair.privateKeyPEM`, and each was confirmed with
/// LibreSSL 3.3.6 before being copied here. With `-sha1`, `-sha256`, `-sha384` or `-sha512` as the digest:
///
///     openssl dgst -sha384 -sign priv.pem msg.bin                              # RS1, RS256, RS384, RS512
///     openssl dgst -sha384 -sign priv.pem -sigopt rsa_padding_mode:pss \
///         -sigopt rsa_pss_saltlen:digest -sigopt rsa_mgf1_md:sha384 msg.bin    # PS256, PS384, PS512
///
/// They matter because the other fixtures sign with swift-crypto, the library that also verifies them: a digest
/// chosen wrongly in the same way on both sides goes unnoticed.
struct RSASignatureVerificationTests {
    static let message = Data("swift-webauthn RSA signature test vector".utf8)

    static let algorithms: [COSEAlgorithmIdentifier] = [
        .algRS1, .algRS256, .algRS384, .algRS512,
        .algPS256, .algPS384, .algPS512,
    ]

    @Test(arguments: algorithms)
    func verifiesAnIndependentSignature(algorithm: COSEAlgorithmIdentifier) throws {
        let signature = try #require(Self.vectors[algorithm])
        try Self.publicKey(declaring: algorithm).verify(signature: signature, data: Self.message)
    }

    /// A signature made for one algorithm must not verify under a key that declares another, even though the RSA key
    /// is the same. Before the digest was taken from the algorithm, every PKCS #1 v1.5 key accepted the RS256
    /// signature and every PSS key the PS256 one.
    @Test(arguments: algorithms, algorithms)
    func rejectsASignatureMadeForAnotherAlgorithm(
        declared: COSEAlgorithmIdentifier,
        signedWith: COSEAlgorithmIdentifier
    ) throws {
        guard declared != signedWith else { return }
        let signature = try #require(Self.vectors[signedWith])
        let publicKey = try Self.publicKey(declaring: declared)
        #expect(throws: WebAuthnError.invalidSignature) {
            try publicKey.verify(signature: signature, data: Self.message)
        }
    }

    @Test(arguments: algorithms)
    func rejectsASignatureOverOtherData(algorithm: COSEAlgorithmIdentifier) throws {
        let signature = try #require(Self.vectors[algorithm])
        let publicKey = try Self.publicKey(declaring: algorithm)
        #expect(throws: WebAuthnError.invalidSignature) {
            try publicKey.verify(signature: signature, data: Self.message + [0])
        }
    }

    @Test(arguments: [COSEAlgorithmIdentifier.algES256, .algES384, .algES512])
    func rejectsAnEllipticCurveAlgorithmOnAnRSAKey(algorithm: COSEAlgorithmIdentifier) throws {
        let signature = try #require(Self.vectors[.algRS256])
        let publicKey = try Self.publicKey(declaring: algorithm)
        #expect(throws: WebAuthnError.unsupportedCOSEAlgorithmForRSAPublicKey) {
            try publicKey.verify(signature: signature, data: Self.message)
        }
    }

    /// The test RSA key as a COSE key that declares `algorithm`.
    static func publicKey(declaring algorithm: COSEAlgorithmIdentifier) throws -> CredentialPublicKey {
        try CredentialPublicKey(
            publicKeyBytes: TestCredentialPublicKeyBuilder().validMockRSA().alg(algorithm).buildAsByteArray()
        )
    }

    static let vectors: [COSEAlgorithmIdentifier: [UInt8]] = [
        .algRS1: bytes(
            """
            0d649bdd8a07f8fac51e2007ff325b97d628f3a82b91e1f276e7cdcec2952f106912e4f27cf548e3afa2af94d0e65a67
            9ecd0a4202e4abc7054f5f23fbf8cae653d0f6b8557ec4ded0d6963f8903fda3fcf8a9f44944bea2ea2a8edef9bcdb6f
            c4c6e8c14e51da77dd871daca565729388bd7896bb98d5fb766d194eb940c4ca77ac181eedbd545d44e4b7b0f3c3a53a
            a50444c253cf1b1c897bae7dcc1e716021cfd17546c1433d0ea28dcb93379a102d22b12d1c620118d823a2875df1f95b
            7a04ba85aa1f4c38573f6f048310c99624a57593a0f3dfac37989bbc319993bbad4907e2b8a2db34ff9f524727d74be0
            193789364297da2b029616c33ee5dd30
            """
        ),
        .algRS256: bytes(
            """
            35945f1dcad530b96b065b204a5a16a1dd1cdcb50aea6500abe3d523cd8507504cb30fa035d4bac42c9eb56a230b02c5
            61861cd6dcdb47872c3289c62ea7bf9220bd867b0e6bd5458867931af52fe8bc22c93733fc60d29ea8130887fe558e3b
            4d5c762342bace331bcc3eac35fabc5af262b1e1b6766b9ebe527e102b78c669e15e67ab48c395d77de319119a528fb5
            a86cf92910ef12f9bc50db7b853050e891e6977f03f16fab41d6ea226c0ab2a333ec7b9311958ae773f92747d3bd140d
            897b9ca00f6f4ed03b01db1d54dc354c2909ae681e358fb4e7d8437dd99c79d223f02bc0bae417bdaca354e28dced3bc
            5df29550583bb566df9ef6cb44d10015
            """
        ),
        .algRS384: bytes(
            """
            7c9001b50f816f397fe36f61bd5d6fc2070caab6528b54400aa10d4c480bd4eb309529cea5067ebfd423a623a12cd551
            8b61dd6d0c07cfa5958f8b01807f76c88153c516aee21412f4348e9c35858dc00ce328a3445f8653524dc583f0698c17
            35d406a84d99d8fd94d4baef08e119ce21e7fb544a2777bbc56ba1830505434501a2e57d2878e027dadd40a436103a6e
            0c20b3d75a763e6ab183643665b46bd21941395d0fc6c8a6e4cb9d3086af72ff68d3c955aadbda6a15f4eb32c4e4f29b
            86d379eb9bec8035d0e464b303e6871cab39750f7c973762bb448b0ff4226cdede5f5dad45b832242811487c9e662578
            5d301ec89f86e5c5d4f2366cd33b67a1
            """
        ),
        .algRS512: bytes(
            """
            8c40d21c2debbcc6dbcceef9688846a1ce3983afeedf17339faa5179d9dc8b3ed93d77d034a6f777709f60b7d90463bc
            d6c1e08bdf88a9a224925920c4014951a1fa1d648da6963aa0883e8f31c604b80c5a8cf235477a6f106da5392f085572
            48bcc4a5648ce4b77466e9f287e17a62f0ab096ac64f5ebc50d42f69d5774b6aeabb44927c1e75365af1136a2057637d
            db7310031ce9c7477a95c9bfca0074f67f04f15e77f66aab6a9966715a10258a3fb4915ba85d2e56f3890329ebff94a2
            7c10f2f4c23a70cf80cc2ac9ea056cc83b03dc334c34765516c189a7bb0d153442ed8bcb6829d7126335e2f7aab13511
            1fc30cb8ee619f7f1ca561068273ab41
            """
        ),
        .algPS256: bytes(
            """
            8b27ba5edecaeb3b6d2b7233be5088f9a3b256686356ac5d4790bc3bce78fe5310dca4acd657ed486d8688d1e292ddba
            737c22de9e30fa4db6465a8774cba9b44270da8a87356bde207c465e7639c07b88c388f2e74bc2ea77129cb8055bb11f
            a66bf1137ac794606b29fe1ce975a1a5efbb7396c1da92413fcaedffe95ca992e65a345eb0d2eeb41689e910794ac97c
            f5e2655c64cf55c3ff70c23f070d10af2cbbc62255a369896efc5e5ccb388d29d74899bfb120151c8a5b2c5fae30ca59
            2e8cf15de75f70f37b68a8ecfe58a92fcb451321e17d86acae4bf4755d436b1b606320970b86489dc72b83ca1d3dd796
            743b9386a27f2d5a4a7797780528dfb0
            """
        ),
        .algPS384: bytes(
            """
            0d4c443d6a94475c9dcd74625144e3424045801fab03d275375f89b7259f34855adcb6131ee7c56eb78d6eec6e58beb3
            d50e263fdb9e101827f3fce9c30edd366dd2b216f42064165e80ac11eb3d3f762d6645580610e710d07529e40d48c050
            5c110e0ef2ccd596feca0207c816c3bec479a60200950d110e0a9833c43d817da87f665493cf2e2151e172723722a317
            5fceecc0d66f1a40e1f9b43e80fc569a521801b02cb836ff1b1ba1053759b8f2312249002cff04ec5cf05e3009b67e7c
            9150fbe5a0507773d9ce6936a3cfdff794dbc05b022e9ad0c4d0e4bc52ed31433609b45ac8e3b58cb191a63a7486a5a2
            a8a01be1cbbd763db460d1b1edddfba5
            """
        ),
        .algPS512: bytes(
            """
            9c08020f59e1fad5eee676cee6f6d32e730be7d4ca9637cc3d03b0395c357c0ab0d657463a8ff7e3d0b9a03af3d44107
            69532479334b4e66c65a6857c39e2301f08ccd072f82b665e2fc93e941e7c9720fd495f4a94ea53b0e685ae918c9beac
            8ce2ec07b8d8be54cb149cc193891c03a9146a8e62366c56552e9e7750b5899a1e2aaa6a8ac9dbe120aae7e8cc2b1969
            590f5be40590403ff6b23616549e9994b8ab32d3da4942d6489a5b9383ed5a755afa2327455ee8e797f85a9223b57e0f
            f3ae9128fa96872cc7039e7389b913e78c1726efac1bea7d5fdb701cd235c9b25f8992d01b84983422263c6c86870062
            8a65878c9529296165ba30a6b33cfef9
            """
        ),
    ]

    /// Decodes hexadecimal that has been wrapped over several lines.
    private static func bytes(_ wrappedHexadecimal: String) -> [UInt8] {
        wrappedHexadecimal.filter { !$0.isWhitespace }.hexadecimal!
    }
}
