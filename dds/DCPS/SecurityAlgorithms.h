/*
 * Distributed under the OpenDDS License.
 * See: http://www.opendds.org/license.html
 */

#ifndef OPENDDS_DCPS_SECURITY_ALGORITHMS_H
#define OPENDDS_DCPS_SECURITY_ALGORITHMS_H

#include <dds/OpenDDSConfigWrapper.h>

#if OPENDDS_CONFIG_SECURITY

#include <dds/DdsSecurityCoreC.h>
#include <dds/Versioned_Namespace.h>

OPENDDS_BEGIN_VERSIONED_NAMESPACE_DECL

namespace OpenDDS {
namespace DCPS {

/// Set value to the DDS Security 1.2 defaults (7.3.11.2, 7.3.12.2 and
/// 7.3.13.2).  A participant that does not send one of the algorithm
/// information parameters is treated as if it had sent these values, which
/// describe a DDS Security 1.1 participant.
inline void default_participant_security_algorithm_info(
  DDS::Security::ParticipantSecurityAlgorithmInfo& value)
{
  using namespace DDS::Security;
  value.digital_signature.trust_chain.supported_mask =
    CBIT_RSASSA_PSS_MGF1SHA256_2048_SHA256 |
    CBIT_RSASSA_PKCS1_V15_2048_SHA256 |
    CBIT_ECDSA_P256_SHA256;
  value.digital_signature.trust_chain.required_mask = CBIT_ECDSA_P256_SHA256;
  value.digital_signature.message_auth.supported_mask =
    CBIT_RSASSA_PSS_MGF1SHA256_2048_SHA256 | CBIT_ECDSA_P256_SHA256;
  value.digital_signature.message_auth.required_mask = CBIT_ECDSA_P256_SHA256;
  value.key_establishment.shared_secret.supported_mask =
    CBIT_DHE_MODP_2048_256 | CBIT_ECDHE_CEUM_P256;
  value.key_establishment.shared_secret.required_mask = CBIT_ECDHE_CEUM_P256;
  value.symmetric_cipher.supported_mask = CBIT_AES128_GCM | CBIT_AES256_GCM;
  value.symmetric_cipher.builtin_endpoints_required_mask = CBIT_AES256_GCM;
  value.symmetric_cipher.builtin_kx_endpoints_required_mask = CBIT_AES256_GCM;
  value.symmetric_cipher.user_endpoints_default_required_mask = CBIT_AES256_GCM;
}

/// Fill config from the DDS Security 1.1 participant security attributes, in
/// place of AccessControl::get_participant_security_config (9.8.1 step 9).
/// Following Table 70 for a governance document without
/// <allowed_crypto_algorithms>, nothing narrows the signature and key
/// establishment algorithms and nothing is required yet; the Authentication
/// plugin adds what it uses.  The symmetric cipher information is the default
/// because the DDS Security 1.1 Cryptographic plugin cannot report it.
inline void participant_security_config_from_attributes(
  DDS::Security::ParticipantSecurityConfig& config,
  const DDS::Security::ParticipantSecurityAttributes& attributes)
{
  using namespace DDS::Security;
  config.allow_unauthenticated_participants = attributes.allow_unauthenticated_participants;
  config.is_access_protected = attributes.is_access_protected;
  config.is_rtps_axk_protected = attributes.is_rtps_protected;
  config.is_rtps_psk_protected = false;
  config.is_discovery_protected = attributes.is_discovery_protected;
  config.is_liveliness_protected = attributes.is_liveliness_protected;
  config.is_key_revision_enabled = false;
  config.plugin_participant_attributes = attributes.plugin_participant_attributes;
  config.ac_endpoint_properties = attributes.ac_endpoint_properties;

  default_participant_security_algorithm_info(config.algorithm_info);
  CryptoAlgorithmRequirements* const auth_requirements[] = {
    &config.algorithm_info.digital_signature.trust_chain,
    &config.algorithm_info.digital_signature.message_auth,
    &config.algorithm_info.key_establishment.shared_secret
  };
  for (size_t i = 0; i < sizeof auth_requirements / sizeof auth_requirements[0]; ++i) {
    auth_requirements[i]->supported_mask = CRYPTO_ALGORITHM_SET_ALL;
    auth_requirements[i]->required_mask = CRYPTO_ALGORITHM_SET_EMPTY;
  }
}

/// CheckCryptoAlgorithmCompatibility from DDS Security 1.2, 7.3.10.1: true if
/// the algorithms in required_mask are in supported_mask or, when
/// required_mask has CRYPTO_ALGORITHM_COMPATIBILITY_MODE, if at least one of
/// them is.
inline bool check_crypto_algorithm_compatibility(
  DDS::Security::CryptoAlgorithmSet supported_mask,
  DDS::Security::CryptoAlgorithmSet required_mask)
{
  using namespace DDS::Security;
  return (required_mask & supported_mask) == required_mask ||
    ((required_mask & supported_mask) != 0 &&
     (required_mask & CRYPTO_ALGORITHM_COMPATIBILITY_MODE) != 0);
}

/// Bits 16 to 30 of a CryptoAlgorithmSet are vendor-specific and are only
/// meaningful for the vendor that sent them (7.3.8).
const DDS::Security::CryptoAlgorithmSet CRYPTO_ALGORITHM_VENDOR_SPECIFIC_MASK = 0x7fff0000;

/// Return the supported_mask to use when the other participant is from a
/// different vendor: without the vendor-specific bits, so that a required
/// vendor-specific algorithm is only accepted in compatibility mode and
/// through another algorithm.
inline DDS::Security::CryptoAlgorithmSet supported_for_peer(
  DDS::Security::CryptoAlgorithmSet supported_mask, bool same_vendor)
{
  return same_vendor ? supported_mask : supported_mask & ~CRYPTO_ALGORITHM_VENDOR_SPECIFIC_MASK;
}

/// CryptoAlgorithmRequirements compatibility (7.3.10.1), in both directions.
inline bool compatible(const DDS::Security::CryptoAlgorithmRequirements& lhs,
                       const DDS::Security::CryptoAlgorithmRequirements& rhs,
                       bool same_vendor)
{
  return check_crypto_algorithm_compatibility(
           supported_for_peer(rhs.supported_mask, same_vendor), lhs.required_mask) &&
    check_crypto_algorithm_compatibility(
           supported_for_peer(lhs.supported_mask, same_vendor), rhs.required_mask);
}

/// ParticipantSecuritySymmetricCipherAlgorithmInfo compatibility (7.3.13.1).
/// user_endpoints_default_required_mask is not part of it.
inline bool compatible(
  const DDS::Security::ParticipantSecuritySymmetricCipherAlgorithmInfo& lhs,
  const DDS::Security::ParticipantSecuritySymmetricCipherAlgorithmInfo& rhs,
  bool same_vendor)
{
  const DDS::Security::CryptoAlgorithmSet lhs_supported =
    supported_for_peer(lhs.supported_mask, same_vendor);
  const DDS::Security::CryptoAlgorithmSet rhs_supported =
    supported_for_peer(rhs.supported_mask, same_vendor);
  return check_crypto_algorithm_compatibility(rhs_supported, lhs.builtin_endpoints_required_mask) &&
    check_crypto_algorithm_compatibility(rhs_supported, lhs.builtin_kx_endpoints_required_mask) &&
    check_crypto_algorithm_compatibility(lhs_supported, rhs.builtin_endpoints_required_mask) &&
    check_crypto_algorithm_compatibility(lhs_supported, rhs.builtin_kx_endpoints_required_mask);
}

/// The algorithm part of the participant security plugin compatibility check
/// in 9.8.2: digital_signature (7.3.11.1), key_establishment (7.3.12.1) and
/// symmetric_cipher (7.3.13.1).
inline bool participant_algorithms_compatible(
  const DDS::Security::ParticipantSecurityAlgorithmInfo& local,
  const DDS::Security::ParticipantSecurityAlgorithmInfo& remote,
  bool same_vendor)
{
  return compatible(local.digital_signature.trust_chain,
                    remote.digital_signature.trust_chain, same_vendor) &&
    compatible(local.digital_signature.message_auth,
               remote.digital_signature.message_auth, same_vendor) &&
    compatible(local.key_establishment.shared_secret,
               remote.key_establishment.shared_secret, same_vendor) &&
    compatible(local.symmetric_cipher, remote.symmetric_cipher, same_vendor);
}

inline bool equal(const DDS::Security::CryptoAlgorithmRequirements& lhs,
                  const DDS::Security::CryptoAlgorithmRequirements& rhs)
{
  return lhs.supported_mask == rhs.supported_mask &&
    lhs.required_mask == rhs.required_mask;
}

inline bool equal(
  const DDS::Security::ParticipantSecurityDigitalSignatureAlgorithmInfo& lhs,
  const DDS::Security::ParticipantSecurityDigitalSignatureAlgorithmInfo& rhs)
{
  return equal(lhs.trust_chain, rhs.trust_chain) && equal(lhs.message_auth, rhs.message_auth);
}

inline bool equal(
  const DDS::Security::ParticipantSecurityKeyEstablishmentAlgorithmInfo& lhs,
  const DDS::Security::ParticipantSecurityKeyEstablishmentAlgorithmInfo& rhs)
{
  return equal(lhs.shared_secret, rhs.shared_secret);
}

inline bool equal(
  const DDS::Security::ParticipantSecuritySymmetricCipherAlgorithmInfo& lhs,
  const DDS::Security::ParticipantSecuritySymmetricCipherAlgorithmInfo& rhs)
{
  return lhs.supported_mask == rhs.supported_mask &&
    lhs.builtin_endpoints_required_mask == rhs.builtin_endpoints_required_mask &&
    lhs.builtin_kx_endpoints_required_mask == rhs.builtin_kx_endpoints_required_mask &&
    lhs.user_endpoints_default_required_mask == rhs.user_endpoints_default_required_mask;
}

} // namespace DCPS
} // namespace OpenDDS

OPENDDS_END_VERSIONED_NAMESPACE_DECL

#endif // OPENDDS_CONFIG_SECURITY

#endif // OPENDDS_DCPS_SECURITY_ALGORITHMS_H
