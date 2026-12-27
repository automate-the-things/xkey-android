package com.automatethethings.xkey.policy

/** What the signature of a policy file rests on. The signing key decides it, never the file. */
enum class PolicySignatureClass {
    /** One classical algorithm: ES256. */
    CLASSICAL,

    /** One composite signature of a classical algorithm and ML-DSA, valid only when both parts verify. */
    HYBRID,
}
