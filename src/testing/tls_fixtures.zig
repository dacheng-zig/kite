//! Offline test-only EC P-256 PKI fixtures (valid 2020-01-01 .. 2120-01-01, NOT for production).
//!
//! | Fixture | CN | Issuer | EKU / Notes | SANs |
//! | --- | --- | --- | --- | --- |
//! | `ca_crt` | `Kite Test Root CA` | self | CA (`BasicConstraints CA:TRUE`) | — |
//! | `server_crt` / `server_key` | `localhost` | `ca_crt` | `serverAuth` | `DNS:localhost`, `DNS:app.example.test`, `DNS:proxy.test`, `IP:127.0.0.1` |
//! | `client_crt` / `client_key` | `kite-test-client` | `ca_crt` | `clientAuth` (mTLS) | — |
//! | `self_signed_crt` / `self_signed_key` | `localhost` | self | `serverAuth` (untrusted by `ca_crt`) | `DNS:localhost`, `DNS:app.example.test`, `DNS:proxy.test`, `IP:127.0.0.1` |

pub const ca_crt =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBazCCARKgAwIBAgICEAAwCgYIKoZIzj0EAwIwHDEaMBgGA1UEAwwRS2l0ZSBU
    \\ZXN0IFJvb3QgQ0EwIBcNMjAwMTAxMDAwMDAwWhgPMjEyMDAxMDEwMDAwMDBaMBwx
    \\GjAYBgNVBAMMEUtpdGUgVGVzdCBSb290IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0D
    \\AQcDQgAEG5FN37En4URZEt9I16z0UFzn6j47B9sP4n1SkEOThSjchthliWqSVSgD
    \\JcIN/LTWnNhV2toWWMMOokeVHK9ngaNCMEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNV
    \\HQ8BAf8EBAMCAQYwHQYDVR0OBBYEFHvx2EF4xOBeRoKrPomP0c6t65saMAoGCCqG
    \\SM49BAMCA0cAMEQCIFIW0Nwoh7kuY9lgqr2QcUxDYctEifsr1RH25SsMRuPgAiAK
    \\La7qVJTdNw9CLCMLIvPg7AyAU0vcTl7FA0V6mR1QYw==
    \\-----END CERTIFICATE-----
;

pub const server_crt =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBjjCCATSgAwIBAgICEAEwCgYIKoZIzj0EAwIwHDEaMBgGA1UEAwwRS2l0ZSBU
    \\ZXN0IFJvb3QgQ0EwIBcNMjAwMTAxMDAwMDAwWhgPMjEyMDAxMDEwMDAwMDBaMBQx
    \\EjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABD8a
    \\UyOnEFT9/JFZBJlywnKGsuza0IGUx/O1DZ44zE6e6Mszj9QumpHuEOEgxTMYJGOS
    \\jtk/RsAuULfMRbft4zyjbDBqMAkGA1UdEwQCMAAwDgYDVR0PAQH/BAQDAgeAMBMG
    \\A1UdJQQMMAoGCCsGAQUFBwMBMDgGA1UdEQQxMC+CCWxvY2FsaG9zdIIQYXBwLmV4
    \\YW1wbGUudGVzdIIKcHJveHkudGVzdIcEfwAAATAKBggqhkjOPQQDAgNIADBFAiEA
    \\9aZ7p+hl6zVn9hMcvBmQPeg9Ihw4Iejv49i+LH174d4CIGRFxnMKfTaIWPHYLB0e
    \\rcJt9HYFm2TZTOmIgY6+x7/w
    \\-----END CERTIFICATE-----
;

pub const server_key =
    \\-----BEGIN EC PRIVATE KEY-----
    \\MHcCAQEEIFwYq/HxoE4g+ltG4Y9iWjAi8PysOlbnvkJcy468xqYxoAoGCCqGSM49
    \\AwEHoUQDQgAEPxpTI6cQVP38kVkEmXLCcoay7NrQgZTH87UNnjjMTp7oyzOP1C6a
    \\ke4Q4SDFMxgkY5KO2T9GwC5Qt8xFt+3jPA==
    \\-----END EC PRIVATE KEY-----
;

pub const client_crt =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBWjCCAQGgAwIBAgICEAIwCgYIKoZIzj0EAwIwHDEaMBgGA1UEAwwRS2l0ZSBU
    \\ZXN0IFJvb3QgQ0EwIBcNMjAwMTAxMDAwMDAwWhgPMjEyMDAxMDEwMDAwMDBaMBsx
    \\GTAXBgNVBAMMEGtpdGUtdGVzdC1jbGllbnQwWTATBgcqhkjOPQIBBggqhkjOPQMB
    \\BwNCAAQJnE4shuWEZbvb3CuA1ZS4wiQrscFuRIevS2OCWTFXZBh9jl2sxsTGVRy4
    \\B9cDxaai7DAIb8Q0bhVrs3/8hM7MozIwMDAJBgNVHRMEAjAAMA4GA1UdDwEB/wQE
    \\AwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAKBggqhkjOPQQDAgNHADBEAiB2OKh+
    \\IV/wgeC2z8d1BTJ94GyUpIR5r+J4QIm6UZa2cAIgZerxbKuPa95y72e8664LKDZr
    \\v5fWNWPtBOKPvaM/XBM=
    \\-----END CERTIFICATE-----
;

pub const client_key =
    \\-----BEGIN EC PRIVATE KEY-----
    \\MHcCAQEEIDuUX2+QwXG0sXnZtGQSjdOQ654iF0E/5oyt8p2iihKuoAoGCCqGSM49
    \\AwEHoUQDQgAECZxOLIblhGW729wrgNWUuMIkK7HBbkSHr0tjglkxV2QYfY5drMbE
    \\xlUcuAfXA8WmouwwCG/ENG4Va7N//ITOzA==
    \\-----END EC PRIVATE KEY-----
;

pub const self_signed_crt =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBhTCCASygAwIBAgICEAMwCgYIKoZIzj0EAwIwFDESMBAGA1UEAwwJbG9jYWxo
    \\b3N0MCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAwMTAxMDAwMDAwWjAUMRIwEAYDVQQD
    \\DAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQz/N8QrWfcP9Qx
    \\M7BYiZfE3L1clZBP4M/nKAWvo7XVjiZkRTsEQ+rt4qjX9MazJfO9VJ2lxVMS13Ag
    \\Re6Ve7X8o2wwajAJBgNVHRMEAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAK
    \\BggrBgEFBQcDATA4BgNVHREEMTAvgglsb2NhbGhvc3SCEGFwcC5leGFtcGxlLnRl
    \\c3SCCnByb3h5LnRlc3SHBH8AAAEwCgYIKoZIzj0EAwIDRwAwRAIgZ9BxWrjQNK3O
    \\AyGv3n5CNu2BHBpEoVd4lzdAIbiS3ZcCIBlCKuTjYrxJudT+JYq8QuUHkCYF0fBQ
    \\gZa8BCfXPH2V
    \\-----END CERTIFICATE-----
;

pub const self_signed_key =
    \\-----BEGIN EC PRIVATE KEY-----
    \\MHcCAQEEIF9qENy0ocUY/C4z7G7o3fpGOtE+ON1kH+Z1KgjBm5i1oAoGCCqGSM49
    \\AwEHoUQDQgAEM/zfEK1n3D/UMTOwWImXxNy9XJWQT+DP5ygFr6O11Y4mZEU7BEPq
    \\7eKo1/TGsyXzvVSdpcVTEtdwIEXulXu1/A==
    \\-----END EC PRIVATE KEY-----
;
