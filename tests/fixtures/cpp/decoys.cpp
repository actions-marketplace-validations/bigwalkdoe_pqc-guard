// Negative fixture: comments/strings mentioning crypto APIs must not be flagged.
#include <string>

// RSA and ECDSA appear in this comment only.
static const std::string doc = "RSA_generate_key and ECDSA_do_sign are classical";

int add(int a, int b) { return a + b; }
