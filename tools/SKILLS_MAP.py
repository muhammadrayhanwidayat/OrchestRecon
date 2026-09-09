"""Declarative map: which skill constants become which data files.

Each entry:
    "<skill-dir-name>": {
        "category": "ssrf",            # payload category / routing key
        "severity": "high",            # default severity for entries
        "owasp": "A10:2021", "cwe": 918,
        "symbols": {
            "SYMBOL_NAME": {"shape": "url_dicts", "target": "payloads/ssrf"},
            ...
        },
        # optionally, names defined *inside* a function body:
        "local_symbols": {"unkeyed_headers": {...}},
    }

Shapes are implemented in tools/extract_skills.py :: SHAPES.
"""

SKILLS = {
    "performing-ssrf-vulnerability-exploitation": {
        "category": "ssrf", "severity": "critical", "owasp": "A10:2021", "cwe": 918,
        "symbols": {
            "METADATA_PAYLOADS": {"shape": "url_dicts", "target": "payloads/ssrf", "technique": "cloud-metadata"},
            "BYPASS_PAYLOADS": {"shape": "url_dicts", "target": "payloads/ssrf", "technique": "ip-encoding-bypass"},
            "INTERNAL_SCAN_PORTS": {"shape": "int_list", "target": "scoring/internal_ports"},
        },
    },
    "exploiting-server-side-request-forgery": {
        "category": "ssrf", "severity": "critical", "owasp": "A10:2021", "cwe": 918,
        "symbols": {
            "METADATA_PAYLOADS": {"shape": "url_dicts", "target": "payloads/ssrf", "technique": "cloud-metadata"},
            "BYPASS_PAYLOADS": {"shape": "url_dicts", "target": "payloads/ssrf", "technique": "ip-encoding-bypass"},
        },
    },
    "exploiting-api-injection-vulnerabilities": {
        "category": "sqli", "severity": "high", "owasp": "API8:2023", "cwe": 89,
        "symbols": {
            "SQL_PAYLOADS": {"shape": "str_list", "target": "payloads/sqli", "kind": "query", "technique": "generic"},
            "NOSQL_PAYLOADS": {"shape": "str_list", "target": "payloads/nosqli", "kind": "json_body", "technique": "operator", "category": "nosqli"},
            "COMMAND_INJECTION_PAYLOADS": {"shape": "str_list", "target": "payloads/command_injection", "kind": "query", "technique": "generic", "category": "command_injection", "cwe": 78},
            "ERROR_SIGNATURES": {"shape": "signature_map", "target": "signatures/db_errors"},
        },
    },
    "exploiting-nosql-injection-vulnerabilities": {
        "category": "nosqli", "severity": "high", "owasp": "A03:2021", "cwe": 943,
        "symbols": {
            "NOSQL_PAYLOADS_JSON": {"shape": "json_body_list", "target": "payloads/nosqli", "technique": "operator"},
            "NOSQL_PAYLOADS_GET": {"shape": "pair_list", "target": "payloads/nosqli", "technique": "query-operator", "kind": "query"},
            "ERROR_INDICATORS": {"shape": "str_list_signatures", "target": "signatures/db_errors", "dbms": "mongodb"},
        },
    },
    "exploiting-prototype-pollution-in-javascript": {
        "category": "prototype_pollution", "severity": "high", "owasp": "A08:2021", "cwe": 1321,
        "symbols": {
            "PROTOTYPE_PAYLOADS": {"shape": "json_body_list", "target": "payloads/prototype_pollution", "technique": "json-proto"},
            "PROTOTYPE_PAYLOADS_QUERY": {"shape": "str_list", "target": "payloads/prototype_pollution", "kind": "query", "technique": "query-proto"},
        },
    },
    "performing-web-cache-poisoning-attack": {
        "category": "cache_poisoning", "severity": "high", "owasp": "A05:2021", "cwe": 444,
        "local_symbols": {
            "unkeyed_headers": {"shape": "header_pairs", "target": "payloads/cache_poisoning", "technique": "unkeyed-header"},
            "deception_paths": {"shape": "str_list", "target": "wordlists/cache_deception_paths"},
        },
    },
    "performing-directory-traversal-testing": {
        "category": "directory_traversal", "severity": "high", "owasp": "A01:2021", "cwe": 22,
        "symbols": {
            "TRAVERSAL_PAYLOADS": {"shape": "str_list", "target": "payloads/directory_traversal", "kind": "query", "technique": "path"},
            "LINUX_INDICATORS": {"shape": "indicator_list", "target": "signatures/traversal_indicators", "os": "linux"},
            "WINDOWS_INDICATORS": {"shape": "indicator_list", "target": "signatures/traversal_indicators", "os": "windows"},
        },
        "local_symbols": {
            "file_param_names": {"shape": "str_list", "target": "wordlists/file_params"},
        },
    },
    "testing-for-xxe-injection-vulnerabilities": {
        "category": "xxe", "severity": "high", "owasp": "A05:2021", "cwe": 611,
        "symbols": {
            "XXE_PAYLOADS": {"shape": "str_dict", "target": "payloads/xxe", "kind": "xml_body"},
        },
    },
    "exploiting-template-injection-vulnerabilities": {
        "category": "ssti", "severity": "high", "owasp": "A03:2021", "cwe": 1336,
        "symbols": {
            "DETECTION_PAYLOADS": {"shape": "nested_payload_dict", "target": "payloads/ssti", "kind": "query", "technique": "detect"},
            "ENGINE_FINGERPRINTS": {"shape": "nested_payload_dict", "target": "payloads/ssti", "kind": "query", "technique": "fingerprint"},
        },
    },
    "testing-for-xss-vulnerabilities-with-burpsuite": {
        "category": "xss", "severity": "medium", "owasp": "A03:2021", "cwe": 79,
        "symbols": {
            "XSS_WORDLIST": {"shape": "str_list", "target": "payloads/xss", "kind": "query", "technique": "reflected"},
        },
    },
    "testing-cors-misconfiguration": {
        "category": "cors", "severity": "medium", "owasp": "A05:2021", "cwe": 942,
        "symbols": {
            "EVIL_ORIGINS": {"shape": "str_list", "target": "payloads/cors", "kind": "header", "technique": "origin-reflection"},
        },
    },
    "testing-for-open-redirect-vulnerabilities": {
        "category": "open_redirect", "severity": "medium", "owasp": "A01:2021", "cwe": 601,
        "symbols": {
            "REDIRECT_PARAMS": {"shape": "str_list", "target": "wordlists/redirect_params"},
            "BYPASS_PAYLOADS": {"shape": "str_list", "target": "payloads/open_redirect", "kind": "query", "technique": "bypass"},
        },
    },
    "testing-for-host-header-injection": {
        "category": "host_header", "severity": "medium", "owasp": "A05:2021", "cwe": 644,
        "symbols": {
            "ALTERNATIVE_HEADERS": {"shape": "str_list", "target": "wordlists/host_headers"},
        },
    },
    "performing-soap-web-service-security-testing": {
        "category": "soap", "severity": "high", "owasp": "A03:2021", "cwe": 611,
        "symbols": {
            "SOAP_NS": {"shape": "drop"},
        },
        "local_symbols": {
            "sqli_payloads": {"shape": "str_list", "target": "payloads/sqli",
                              "kind": "xml_body", "technique": "soap-body", "category": "sqli", "cwe": 89},
            "sql_errors": {"shape": "str_list_signatures", "target": "signatures/db_errors", "dbms": "generic"},
        },
    },
    "performing-graphql-security-assessment": {
        "category": "graphql", "severity": "medium", "owasp": "API8:2023", "cwe": 400,
        "local_symbols": {
            "batch": {"shape": "graphql_ops", "target": "payloads/graphql", "technique": "batch"},
            "queries": {"shape": "graphql_ops", "target": "payloads/graphql", "technique": "unauth-query"},
        },
    },
    "performing-graphql-introspection-attack": {
        "category": "graphql", "severity": "medium", "owasp": "API8:2023", "cwe": 200,
        "local_symbols": {
            "INTROSPECTION_QUERY": {"shape": "graphql_ops", "target": "payloads/graphql", "technique": "introspection"},
            "introspection_query": {"shape": "graphql_ops", "target": "payloads/graphql", "technique": "introspection"},
        },
    },
    "testing-for-json-web-token-vulnerabilities": {
        "category": "jwt", "severity": "high", "owasp": "API2:2023", "cwe": 347,
        "symbols": {
            "COMMON_SECRETS": {"shape": "str_list", "target": "wordlists/jwt_secrets"},
        },
        "local_symbols": {
            "payloads": {"shape": "str_list", "target": "payloads/jwt", "kind": "header",
                         "technique": "kid-injection"},
        },
    },
    "performing-web-application-firewall-bypass": {
        "category": "waf_bypass", "severity": "info", "owasp": "A03:2021", "cwe": 20,
        "local_symbols": {
            "encodings": {"shape": "str_dict", "target": "payloads/waf_bypass", "kind": "transform"},
            "sqli": {"shape": "str_list", "target": "payloads/sqli", "technique": "waf-evasion"},
            "traversal": {"shape": "str_list", "target": "payloads/directory_traversal", "technique": "waf-evasion"},
        },
    },
    "implementing-attack-surface-management": {
        "category": "scoring", "severity": "info",
        "symbols": {
            "PORT_RISK_WEIGHTS": {"shape": "weights_dict", "target": "scoring/port_risk_weights"},
            "HIGH_RISK_TECHNOLOGIES": {"shape": "weights_dict", "target": "scoring/tech_risk"},
            "SENSITIVE_SERVICE_INDICATORS": {"shape": "drop"},
        },
    },
    "performing-subdomain-enumeration-with-subfinder": {
        "category": "takeover", "severity": "high", "owasp": "A05:2021", "cwe": 350,
        "local_symbols": {
            "takeover_services": {"shape": "cname_list", "target": "signatures/takeover_cnames"},
            "cloud_cnames": {"shape": "cname_list", "target": "signatures/takeover_cnames"},
        },
    },
    "performing-hash-cracking-with-hashcat": {
        "category": "scoring", "severity": "info",
        "symbols": {
            "HASH_PATTERNS": {"shape": "hash_patterns", "target": "signatures/hash_patterns"},
        },
    },
}
