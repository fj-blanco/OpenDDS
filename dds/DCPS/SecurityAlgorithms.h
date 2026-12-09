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
