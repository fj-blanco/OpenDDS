/*
 * Distributed under the OpenDDS License.
 * See: http://www.opendds.org/license.html
 */

#include <dds/OpenDDSConfigWrapper.h>

#if OPENDDS_CONFIG_SECURITY

#include <dds/DCPS/SecurityAlgorithms.h>

#include <gtest/gtest.h>

namespace {

using namespace DDS::Security;
using namespace OpenDDS::DCPS;

TEST(dds_DCPS_SecurityAlgorithms, Version11Defaults)
{
  ParticipantSecurityAlgorithmInfo value;
  default_participant_security_algorithm_info(value);

  EXPECT_EQ(CBIT_RSASSA_PSS_MGF1SHA256_2048_SHA256 | CBIT_RSASSA_PKCS1_V15_2048_SHA256 |
            CBIT_ECDSA_P256_SHA256,
            value.digital_signature.trust_chain.supported_mask);
  EXPECT_EQ(CBIT_ECDSA_P256_SHA256, value.digital_signature.trust_chain.required_mask);
  EXPECT_EQ(CBIT_RSASSA_PSS_MGF1SHA256_2048_SHA256 | CBIT_ECDSA_P256_SHA256,
            value.digital_signature.message_auth.supported_mask);
  EXPECT_EQ(CBIT_ECDSA_P256_SHA256, value.digital_signature.message_auth.required_mask);
  EXPECT_EQ(CBIT_DHE_MODP_2048_256 | CBIT_ECDHE_CEUM_P256,
            value.key_establishment.shared_secret.supported_mask);
  EXPECT_EQ(CBIT_ECDHE_CEUM_P256, value.key_establishment.shared_secret.required_mask);
  EXPECT_EQ(CBIT_AES128_GCM | CBIT_AES256_GCM, value.symmetric_cipher.supported_mask);
  EXPECT_EQ(CBIT_AES256_GCM, value.symmetric_cipher.builtin_endpoints_required_mask);
  EXPECT_EQ(CBIT_AES256_GCM, value.symmetric_cipher.builtin_kx_endpoints_required_mask);
  EXPECT_EQ(CBIT_AES256_GCM, value.symmetric_cipher.user_endpoints_default_required_mask);
}

const CryptoAlgorithmBit VENDOR_BIT = 0x00010000;

TEST(dds_DCPS_SecurityAlgorithms, CheckCryptoAlgorithmCompatibility)
{
  EXPECT_TRUE(check_crypto_algorithm_compatibility(0x7, 0x3));
  EXPECT_TRUE(check_crypto_algorithm_compatibility(0x7, CRYPTO_ALGORITHM_SET_EMPTY));
  EXPECT_FALSE(check_crypto_algorithm_compatibility(0x1, 0x3));
  EXPECT_TRUE(check_crypto_algorithm_compatibility(
    0x1, 0x3 | CRYPTO_ALGORITHM_COMPATIBILITY_MODE));
  EXPECT_FALSE(check_crypto_algorithm_compatibility(
    0x4, 0x3 | CRYPTO_ALGORITHM_COMPATIBILITY_MODE));
}

TEST(dds_DCPS_SecurityAlgorithms, CompatibilityIsBilateral)
{
  CryptoAlgorithmRequirements lhs = {0x3, 0x1};
  CryptoAlgorithmRequirements rhs = {0x1, 0x1};
  EXPECT_TRUE(compatible(lhs, rhs, true));
  EXPECT_TRUE(compatible(rhs, lhs, true));

  // rhs no longer supports what lhs requires.
  rhs.supported_mask = 0x2;
  rhs.required_mask = 0x2;
  EXPECT_FALSE(compatible(lhs, rhs, true));
  EXPECT_FALSE(compatible(rhs, lhs, true));
}

TEST(dds_DCPS_SecurityAlgorithms, DefaultsAreCompatible)
{
  ParticipantSecurityAlgorithmInfo lhs;
  ParticipantSecurityAlgorithmInfo rhs;
  default_participant_security_algorithm_info(lhs);
  default_participant_security_algorithm_info(rhs);
  EXPECT_TRUE(participant_algorithms_compatible(lhs, rhs, true));
  EXPECT_TRUE(participant_algorithms_compatible(lhs, rhs, false));
}

TEST(dds_DCPS_SecurityAlgorithms, VendorSpecificBits)
{
  ParticipantSecurityAlgorithmInfo local;
  ParticipantSecurityAlgorithmInfo remote;
  default_participant_security_algorithm_info(local);
  default_participant_security_algorithm_info(remote);
  CryptoAlgorithmRequirements& local_kx = local.key_establishment.shared_secret;
  CryptoAlgorithmRequirements& remote_kx = remote.key_establishment.shared_secret;
  local_kx.supported_mask |= VENDOR_BIT;
  remote_kx.supported_mask |= VENDOR_BIT;
  remote_kx.required_mask = VENDOR_BIT;

  // The bit is only meaningful between participants of the same vendor.
  EXPECT_TRUE(participant_algorithms_compatible(local, remote, true));
  EXPECT_FALSE(participant_algorithms_compatible(local, remote, false));

  // In compatibility mode a standard algorithm can be used instead.
  remote_kx.required_mask = VENDOR_BIT | CBIT_ECDHE_CEUM_P256 | CRYPTO_ALGORITHM_COMPATIBILITY_MODE;
  EXPECT_TRUE(participant_algorithms_compatible(local, remote, false));

  // But not one the other participant does not support.
  local_kx.supported_mask = CBIT_DHE_MODP_2048_256 | VENDOR_BIT;
  local_kx.required_mask = CBIT_DHE_MODP_2048_256;
  EXPECT_FALSE(participant_algorithms_compatible(local, remote, false));
  EXPECT_TRUE(participant_algorithms_compatible(local, remote, true));
}

TEST(dds_DCPS_SecurityAlgorithms, SymmetricCipherCompatibility)
{
  ParticipantSecurityAlgorithmInfo lhs;
  ParticipantSecurityAlgorithmInfo rhs;
  default_participant_security_algorithm_info(lhs);
  default_participant_security_algorithm_info(rhs);

  rhs.symmetric_cipher.supported_mask = CBIT_AES128_GCM;
  rhs.symmetric_cipher.builtin_endpoints_required_mask = CBIT_AES128_GCM;
  rhs.symmetric_cipher.builtin_kx_endpoints_required_mask = CBIT_AES128_GCM;
  EXPECT_FALSE(participant_algorithms_compatible(lhs, rhs, true));

  // user_endpoints_default_required_mask is not part of the check (7.3.13.1).
  default_participant_security_algorithm_info(rhs);
  rhs.symmetric_cipher.user_endpoints_default_required_mask = VENDOR_BIT;
  EXPECT_TRUE(participant_algorithms_compatible(lhs, rhs, false));
}

} // namespace

#endif // OPENDDS_CONFIG_SECURITY
