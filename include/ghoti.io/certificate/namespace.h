/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Certificate.
 *
 * Ghoti.io Certificate is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io Certificate is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file namespace.h
 *
 * Maps every public name of this library into its version namespace.
 *
 * Kept in one file rather than beside each declaration: a type rename has to
 * be in effect before any struct tag that uses the name, and an internal
 * header may define such a tag without including the public header that
 * declares the typedef.
 *
 * `make check-symbols` fails if an exported symbol is missing from this list.
 */

#ifndef GHOTI_IO_GCERT_NAMESPACE_H
#define GHOTI_IO_GCERT_NAMESPACE_H

#include <ghoti.io/certificate/libver.h>

/// @cond HIDDEN_SYMBOLS

/* Public types and functions. */
#define GCERT_AccessDescription GHOTIIO_CERTIFICATE(GCERT_AccessDescription)
#define GCERT_Allocator GHOTIIO_CERTIFICATE(GCERT_Allocator)
#define GCERT_Chain GHOTIIO_CERTIFICATE(GCERT_Chain)
#define GCERT_ChainFailure GHOTIIO_CERTIFICATE(GCERT_ChainFailure)
#define GCERT_Cms GHOTIIO_CERTIFICATE(GCERT_Cms)
#define GCERT_CmsAlgorithm GHOTIIO_CERTIFICATE(GCERT_CmsAlgorithm)
#define GCERT_CmsAttribute GHOTIIO_CERTIFICATE(GCERT_CmsAttribute)
#define GCERT_CmsCertificate GHOTIIO_CERTIFICATE(GCERT_CmsCertificate)
#define GCERT_CmsCertificateKind GHOTIIO_CERTIFICATE(GCERT_CmsCertificateKind)
#define GCERT_CmsRevocation GHOTIIO_CERTIFICATE(GCERT_CmsRevocation)
#define GCERT_CmsRevocationKind GHOTIIO_CERTIFICATE(GCERT_CmsRevocationKind)
#define GCERT_CmsSignedData GHOTIIO_CERTIFICATE(GCERT_CmsSignedData)
#define GCERT_CmsSigner GHOTIIO_CERTIFICATE(GCERT_CmsSigner)
#define GCERT_CmsSignerIdKind GHOTIIO_CERTIFICATE(GCERT_CmsSignerIdKind)
#define GCERT_CmsValue GHOTIIO_CERTIFICATE(GCERT_CmsValue)
#define GCERT_Crl GHOTIIO_CERTIFICATE(GCERT_Crl)
#define GCERT_CrlCandidate GHOTIIO_CERTIFICATE(GCERT_CrlCandidate)
#define GCERT_CrlIdp GHOTIIO_CERTIFICATE(GCERT_CrlIdp)
#define GCERT_CrlIndex GHOTIIO_CERTIFICATE(GCERT_CrlIndex)
#define GCERT_CrlOptions GHOTIIO_CERTIFICATE(GCERT_CrlOptions)
#define GCERT_Der GHOTIIO_CERTIFICATE(GCERT_Der)
#define GCERT_DistPoint GHOTIIO_CERTIFICATE(GCERT_DistPoint)
#define GCERT_EvidenceSource GHOTIIO_CERTIFICATE(GCERT_EvidenceSource)
#define GCERT_Key GHOTIIO_CERTIFICATE(GCERT_Key)
#define GCERT_PssParams GHOTIIO_CERTIFICATE(GCERT_PssParams)
#define GCERT_Limits GHOTIIO_CERTIFICATE(GCERT_Limits)
#define GCERT_NameAttr GHOTIIO_CERTIFICATE(GCERT_NameAttr)
#define GCERT_NameOptions GHOTIIO_CERTIFICATE(GCERT_NameOptions)
#define GCERT_Ocsp GHOTIIO_CERTIFICATE(GCERT_Ocsp)
#define GCERT_OutcomeStatus GHOTIIO_CERTIFICATE(GCERT_OutcomeStatus)
#define GCERT_PathVerdict GHOTIIO_CERTIFICATE(GCERT_PathVerdict)
#define GCERT_Pkcs12 GHOTIIO_CERTIFICATE(GCERT_Pkcs12)
#define GCERT_Pkcs8 GHOTIIO_CERTIFICATE(GCERT_Pkcs8)
#define GCERT_PolicyInputs GHOTIIO_CERTIFICATE(GCERT_PolicyInputs)
#define GCERT_PolicySet GHOTIIO_CERTIFICATE(GCERT_PolicySet)
#define GCERT_Result GHOTIIO_CERTIFICATE(GCERT_Result)
#define GCERT_Revocation GHOTIIO_CERTIFICATE(GCERT_Revocation)
#define GCERT_RevocationAnswer GHOTIIO_CERTIFICATE(GCERT_RevocationAnswer)
#define GCERT_RevocationCheck GHOTIIO_CERTIFICATE(GCERT_RevocationCheck)
#define GCERT_RevocationOutcome GHOTIIO_CERTIFICATE(GCERT_RevocationOutcome)
#define GCERT_RevocationPolicy GHOTIIO_CERTIFICATE(GCERT_RevocationPolicy)
#define GCERT_RevocationReason GHOTIIO_CERTIFICATE(GCERT_RevocationReason)
#define GCERT_RevocationResult GHOTIIO_CERTIFICATE(GCERT_RevocationResult)
#define GCERT_RevocationScope GHOTIIO_CERTIFICATE(GCERT_RevocationScope)
#define GCERT_RevocationStatus GHOTIIO_CERTIFICATE(GCERT_RevocationStatus)
#define GCERT_RevocationStore GHOTIIO_CERTIFICATE(GCERT_RevocationStore)
#define GCERT_RevocationStoreStats GHOTIIO_CERTIFICATE(GCERT_RevocationStoreStats)
#define GCERT_RevocationTarget GHOTIIO_CERTIFICATE(GCERT_RevocationTarget)
#define GCERT_RevocationUrl GHOTIIO_CERTIFICATE(GCERT_RevocationUrl)
#define GCERT_SigScheme GHOTIIO_CERTIFICATE(GCERT_SigScheme)
#define GCERT_TrustStore GHOTIIO_CERTIFICATE(GCERT_TrustStore)
#define GCERT_X509 GHOTIIO_CERTIFICATE(GCERT_X509)
#define GCERT_X509_Signer GHOTIIO_CERTIFICATE(GCERT_X509_Signer)
#define GCERT_X509_Tbs GHOTIIO_CERTIFICATE(GCERT_X509_Tbs)

#define gcert_allocator_default GHOTIIO_CERTIFICATE(gcert_allocator_default)
#define gcert_chain_build GHOTIIO_CERTIFICATE(gcert_chain_build)
#define gcert_chain_build_policy GHOTIIO_CERTIFICATE(gcert_chain_build_policy)
#define gcert_crl_check GHOTIIO_CERTIFICATE(gcert_crl_check)
#define gcert_cms_free GHOTIIO_CERTIFICATE(gcert_cms_free)
#define gcert_cms_parse GHOTIIO_CERTIFICATE(gcert_cms_parse)
#define gcert_cms_signed_data GHOTIIO_CERTIFICATE(gcert_cms_signed_data)
#define GCERT_CmsIntegrity GHOTIIO_CERTIFICATE(GCERT_CmsIntegrity)
#define GCERT_CmsSignature GHOTIIO_CERTIFICATE(GCERT_CmsSignature)
#define GCERT_CmsVerifyInput GHOTIIO_CERTIFICATE(GCERT_CmsVerifyInput)
#define GCERT_CmsSignerReport GHOTIIO_CERTIFICATE(GCERT_CmsSignerReport)
#define GCERT_CmsNewAttribute GHOTIIO_CERTIFICATE(GCERT_CmsNewAttribute)
#define GCERT_CmsSignRequest GHOTIIO_CERTIFICATE(GCERT_CmsSignRequest)
#define GCERT_CmsSignFunction GHOTIIO_CERTIFICATE(GCERT_CmsSignFunction)
#define GCERT_CmsNewSigner GHOTIIO_CERTIFICATE(GCERT_CmsNewSigner)
#define GCERT_CmsNewContent GHOTIIO_CERTIFICATE(GCERT_CmsNewContent)
#define GCERT_CmsNewMessage GHOTIIO_CERTIFICATE(GCERT_CmsNewMessage)
#define gcert_cms_verify_signer GHOTIIO_CERTIFICATE(gcert_cms_verify_signer)
#define gcert_cms_signature_timestamp_next GHOTIIO_CERTIFICATE(gcert_cms_signature_timestamp_next)
#define gcert_cms_archived_revocation_next GHOTIIO_CERTIFICATE(gcert_cms_archived_revocation_next)
#define gcert_cms_sign GHOTIIO_CERTIFICATE(gcert_cms_sign)
#define gcert_cms_signed_attributes GHOTIIO_CERTIFICATE(gcert_cms_signed_attributes)
#define gcert_cms_add_unsigned_attribute GHOTIIO_CERTIFICATE(gcert_cms_add_unsigned_attribute)
#define gcert_cms_revocation_archival GHOTIIO_CERTIFICATE(gcert_cms_revocation_archival)
#define gcert_tsp_request_build GHOTIIO_CERTIFICATE(gcert_tsp_request_build)
#define gcert_tsp_request_parse GHOTIIO_CERTIFICATE(gcert_tsp_request_parse)
#define gcert_tsp_response_parse GHOTIIO_CERTIFICATE(gcert_tsp_response_parse)
#define gcert_tsp_token_parse GHOTIIO_CERTIFICATE(gcert_tsp_token_parse)
#define gcert_tsp_token_info GHOTIIO_CERTIFICATE(gcert_tsp_token_info)
#define gcert_tsp_token_cms GHOTIIO_CERTIFICATE(gcert_tsp_token_cms)
#define gcert_tsp_token_free GHOTIIO_CERTIFICATE(gcert_tsp_token_free)
#define gcert_tsp_token_verify GHOTIIO_CERTIFICATE(gcert_tsp_token_verify)
#define gcert_tsp_token_verify_signature GHOTIIO_CERTIFICATE(gcert_tsp_token_verify_signature)
#define gcert_cms_encoding_free GHOTIIO_CERTIFICATE(gcert_cms_encoding_free)
#define gcert_crl_aia_next GHOTIIO_CERTIFICATE(gcert_crl_aia_next)
#define gcert_crl_contains GHOTIIO_CERTIFICATE(gcert_crl_contains)
#define gcert_crl_freshest_next GHOTIIO_CERTIFICATE(gcert_crl_freshest_next)
#define gcert_crl_index_build GHOTIIO_CERTIFICATE(gcert_crl_index_build)
#define gcert_crl_index_free GHOTIIO_CERTIFICATE(gcert_crl_index_free)
#define gcert_crl_parse GHOTIIO_CERTIFICATE(gcert_crl_parse)
#define gcert_crl_signed_by GHOTIIO_CERTIFICATE(gcert_crl_signed_by)
#define gcert_der_tlv GHOTIIO_CERTIFICATE(gcert_der_tlv)
#define gcert_general_names_next GHOTIIO_CERTIFICATE(gcert_general_names_next)
#define gcert_ip_parse GHOTIIO_CERTIFICATE(gcert_ip_parse)
#define gcert_key_free GHOTIIO_CERTIFICATE(gcert_key_free)
#define gcert_key_from_parts GHOTIIO_CERTIFICATE(gcert_key_from_parts)
#define gcert_key_from_pem GHOTIIO_CERTIFICATE(gcert_key_from_pem)
#define gcert_key_from_pkcs8 GHOTIIO_CERTIFICATE(gcert_key_from_pkcs8)
#define gcert_key_from_rsa GHOTIIO_CERTIFICATE(gcert_key_from_rsa)
#define gcert_key_kind GHOTIIO_CERTIFICATE(gcert_key_kind)
#define gcert_key_matches GHOTIIO_CERTIFICATE(gcert_key_matches)
#define gcert_key_public GHOTIIO_CERTIFICATE(gcert_key_public)
#define gcert_key_scheme_fits GHOTIIO_CERTIFICATE(gcert_key_scheme_fits)
#define gcert_key_scheme_fits_digest \
  GHOTIIO_CERTIFICATE(gcert_key_scheme_fits_digest)
#define gcert_key_scheme_fits_tls12 GHOTIIO_CERTIFICATE(gcert_key_scheme_fits_tls12)
#define gcert_key_sign GHOTIIO_CERTIFICATE(gcert_key_sign)
#define gcert_key_sign_digest GHOTIIO_CERTIFICATE(gcert_key_sign_digest)
#define gcert_key_sign_tls12 GHOTIIO_CERTIFICATE(gcert_key_sign_tls12)
#define gcert_key_signature_max GHOTIIO_CERTIFICATE(gcert_key_signature_max)
#define gcert_key_to_pkcs8 GHOTIIO_CERTIFICATE(gcert_key_to_pkcs8)
#define gcert_limits_default GHOTIIO_CERTIFICATE(gcert_limits_default)
#define gcert_name_options_default GHOTIIO_CERTIFICATE(gcert_name_options_default)
#define gcert_ocsp_cert_next GHOTIIO_CERTIFICATE(gcert_ocsp_cert_next)
#define gcert_ocsp_check GHOTIIO_CERTIFICATE(gcert_ocsp_check)
#define gcert_ocsp_nonce GHOTIIO_CERTIFICATE(gcert_ocsp_nonce)
#define gcert_ocsp_nonce_generate GHOTIIO_CERTIFICATE(gcert_ocsp_nonce_generate)
#define gcert_ocsp_parse GHOTIIO_CERTIFICATE(gcert_ocsp_parse)
#define gcert_ocsp_request_build GHOTIIO_CERTIFICATE(gcert_ocsp_request_build)
#define gcert_ocsp_request_url GHOTIIO_CERTIFICATE(gcert_ocsp_request_url)
#define gcert_ocsp_responder_id GHOTIIO_CERTIFICATE(gcert_ocsp_responder_id)
#define gcert_ocsp_signed_by GHOTIIO_CERTIFICATE(gcert_ocsp_signed_by)
#define gcert_ocsp_status GHOTIIO_CERTIFICATE(gcert_ocsp_status)
#define gcert_pem_decode GHOTIIO_CERTIFICATE(gcert_pem_decode)
#define gcert_pem_encode GHOTIIO_CERTIFICATE(gcert_pem_encode)
#define gcert_pem_next GHOTIIO_CERTIFICATE(gcert_pem_next)
#define gcert_pkcs12_open GHOTIIO_CERTIFICATE(gcert_pkcs12_open)
#define gcert_pkcs8_decrypt GHOTIIO_CERTIFICATE(gcert_pkcs8_decrypt)
#define gcert_pkcs8_encrypt GHOTIIO_CERTIFICATE(gcert_pkcs8_encrypt)
#define gcert_pkcs8_parse GHOTIIO_CERTIFICATE(gcert_pkcs8_parse)
#define gcert_policy_set_next GHOTIIO_CERTIFICATE(gcert_policy_set_next)
#define gcert_random_bytes GHOTIIO_CERTIFICATE(gcert_random_bytes)
#define gcert_result_string GHOTIIO_CERTIFICATE(gcert_result_string)
#define gcert_revocation_check_path GHOTIIO_CERTIFICATE(gcert_revocation_check_path)
#define gcert_revocation_id GHOTIIO_CERTIFICATE(gcert_revocation_id)
#define gcert_revocation_policy_default GHOTIIO_CERTIFICATE(gcert_revocation_policy_default)
#define gcert_revocation_result_free GHOTIIO_CERTIFICATE(gcert_revocation_result_free)
#define gcert_revocation_verdict GHOTIIO_CERTIFICATE(gcert_revocation_verdict)
#define gcert_revstore_add_crl GHOTIIO_CERTIFICATE(gcert_revstore_add_crl)
#define gcert_revstore_add_fetched GHOTIIO_CERTIFICATE(gcert_revstore_add_fetched)
#define gcert_revstore_add_ocsp GHOTIIO_CERTIFICATE(gcert_revstore_add_ocsp)
#define gcert_revstore_expire GHOTIIO_CERTIFICATE(gcert_revstore_expire)
#define gcert_revstore_free GHOTIIO_CERTIFICATE(gcert_revstore_free)
#define gcert_revstore_may_be_revoked GHOTIIO_CERTIFICATE(gcert_revstore_may_be_revoked)
#define gcert_revstore_new GHOTIIO_CERTIFICATE(gcert_revstore_new)
#define gcert_revstore_serve GHOTIIO_CERTIFICATE(gcert_revstore_serve)
#define gcert_revstore_stats GHOTIIO_CERTIFICATE(gcert_revstore_stats)
#define gcert_selftest GHOTIIO_CERTIFICATE(gcert_selftest)
#define gcert_trust_add_der GHOTIIO_CERTIFICATE(gcert_trust_add_der)
#define gcert_trust_add_file GHOTIIO_CERTIFICATE(gcert_trust_add_file)
#define gcert_trust_add_pem GHOTIIO_CERTIFICATE(gcert_trust_add_pem)
#define gcert_trust_add_system GHOTIIO_CERTIFICATE(gcert_trust_add_system)
#define gcert_trust_count GHOTIIO_CERTIFICATE(gcert_trust_count)
#define gcert_trust_find_issuers GHOTIIO_CERTIFICATE(gcert_trust_find_issuers)
#define gcert_trust_free GHOTIIO_CERTIFICATE(gcert_trust_free)
#define gcert_trust_get GHOTIIO_CERTIFICATE(gcert_trust_get)
#define gcert_trust_new GHOTIIO_CERTIFICATE(gcert_trust_new)
#define gcert_version_number GHOTIIO_CERTIFICATE(gcert_version_number)
#define gcert_version_string GHOTIIO_CERTIFICATE(gcert_version_string)
#define gcert_x509_aia_next GHOTIIO_CERTIFICATE(gcert_x509_aia_next)
#define gcert_x509_crl_dp_next GHOTIIO_CERTIFICATE(gcert_x509_crl_dp_next)
#define gcert_x509_eku_next GHOTIIO_CERTIFICATE(gcert_x509_eku_next)
#define gcert_x509_hostname GHOTIIO_CERTIFICATE(gcert_x509_hostname)
#define gcert_x509_issue GHOTIIO_CERTIFICATE(gcert_x509_issue)
#define gcert_x509_name_attr GHOTIIO_CERTIFICATE(gcert_x509_name_attr)
#define gcert_x509_name_equal GHOTIIO_CERTIFICATE(gcert_x509_name_equal)
#define gcert_x509_parse GHOTIIO_CERTIFICATE(gcert_x509_parse)
#define gcert_x509_path GHOTIIO_CERTIFICATE(gcert_x509_path)
#define gcert_x509_path_policy GHOTIIO_CERTIFICATE(gcert_x509_path_policy)
#define gcert_x509_purpose GHOTIIO_CERTIFICATE(gcert_x509_purpose)
#define gcert_x509_san_next GHOTIIO_CERTIFICATE(gcert_x509_san_next)
#define gcert_x509_signed_by GHOTIIO_CERTIFICATE(gcert_x509_signed_by)
#define gcert_x509_tls_feature_next GHOTIIO_CERTIFICATE(gcert_x509_tls_feature_next)
#define gcert_x509_verify_dns GHOTIIO_CERTIFICATE(gcert_x509_verify_dns)
#define gcert_x509_verify_email GHOTIIO_CERTIFICATE(gcert_x509_verify_email)
#define gcert_x509_verify_host GHOTIIO_CERTIFICATE(gcert_x509_verify_host)
#define gcert_x509_verify_ip GHOTIIO_CERTIFICATE(gcert_x509_verify_ip)
#define gcert_x509_verify_signature GHOTIIO_CERTIFICATE(gcert_x509_verify_signature)
#define gcert_x509_verify_signature_tls12 GHOTIIO_CERTIFICATE(gcert_x509_verify_signature_tls12)
#define gcert_x509_verify_uri GHOTIIO_CERTIFICATE(gcert_x509_verify_uri)

/// @endcond

#endif /* GHOTI_IO_GCERT_NAMESPACE_H */
