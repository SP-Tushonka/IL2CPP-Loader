#pragma once

// The SPT server signs its own certificate, so the client's TLS checks have to accept it. The websocket's
// validator returns true and Unity's certificate callback returns UNITYTLS_X509VERIFY_SUCCESS, which is 0.

inline const CodePatch kWebSocketCertificate{
	.name = "websocket-certificate",
	.type = "MobileTlsContext",
	.method = "ValidateCertificate",
	.params = "X509Certificate2, X509Chain",
	.anchor = "48 83 EC 38 48 8B 41 10 48 85 C0 74 40 4C 8B CA",
	.site = 0,
	.original = "48 83 EC 38 48 8B 41 10 48 85 C0 74 40 4C 8B CA",
	// mov eax, 1 / ret
	.replacement = "B8 01 00 00 00 C3 CC CC CC CC CC CC CC CC CC CC",
	.expects = {},
};

inline const CodePatch kUnityTlsVerify{
	.name = "unitytls-verify",
	.type = "UnityTlsContext",
	.method = "VerifyCallback",
	.params = "unitytls_x509list_ref, unitytls_errorstate*",
	.anchor = "48 89 5C 24 18 48 89 74 24 20 48 89 4C 24 08 57 41 56 41 57",
	.site = 0,
	.original = "48 89 5C 24 18 48 89 74 24 20 48 89 4C 24 08",
	// xor eax, eax / ret
	.replacement = "33 C0 C3 CC CC CC CC CC CC CC CC CC CC CC CC",
	.expects = {},
};
