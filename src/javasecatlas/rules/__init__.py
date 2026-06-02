from .builtin import (
    FileUploadRule,
    PathTraversalRule,
    SpelInjectionRule,
    SsrfRule,
    XxeRule,
)


def default_rules():
    return [
        SsrfRule(),
        XxeRule(),
        SpelInjectionRule(),
        PathTraversalRule(),
        FileUploadRule(),
    ]

