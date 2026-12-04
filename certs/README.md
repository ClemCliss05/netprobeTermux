NetProbe Compatibility Note

When this CA is supplied through "--cafile", NetProbe relaxes OpenSSL's "VERIFY_X509_STRICT" checks because this legacy test CA does not include a Key Usage extension.

Certificate verification and hostname checking remain enabled. This is a compatibility measure for this test certificate, not a recommended production trust configuration.
