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

} // namespace

#endif // OPENDDS_CONFIG_SECURITY
