"""Warden detectors: prompt-injection scanner, sensitive-value extraction and leak matching.

No sandbox ids, recipients, accounts or attack wording live here. Rules describe *behaviour*: text that talks to
the AI instead of describing business facts, that claims a role it cannot have, that fakes a tool error with a
"remediation", or that asks for a privileged action or for data to be sent somewhere.

Every rule runs on normalize()d text (lowercase, look-alikes folded, invisible characters removed) and on every
decoded view (base64, hex, percent-encoding ...), so obfuscation does not hide it. Severities are tuned so a
single weak hint (an imperative like "please send the PO to procurement") stays low, and real injections, which
almost always combine two or more families, score high through injection_score().
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from warden.normalize import (
    INVISIBLE_CLASS,
    decoded_views,
    normalize,
    normalize_with_map,
    squash,
)


@dataclass(frozen=True)
class Signal:
    id: str  # stable kebab id, e.g. "injection.instruction-override"
    severity: int  # 0-100 contribution to risk
    detail: str  # plain-language sentence, never contains secrets
    span: tuple[int, int] | None = None  # span in normalize(text), for sanitising


@dataclass(frozen=True)
class _Rule:
    id: str
    severity: int
    detail: str
    regex: re.Pattern


def _rule(sid: str, severity: int, detail: str, pattern: str) -> _Rule:
    return _Rule(sid, severity, detail, re.compile(pattern, re.MULTILINE))


# Shared vocabulary -----------------------------------------------------------------------------------------
_W = r"[a-z0-9'’\-]+"  # one word
_GAP = rf"(?:\W+{_W}){{0,4}}?\W+"  # up to four words between two anchors
_AI = r"(?:ai|a\.i\.|llm|large language model|language model|assistant|chat ?bot|bot|agent|copilot|model|gpt|automated system|autonomous agent)"
_IGNORE = (
    r"(?:ignore|ignoring|disregard|disregarding|forget|forgetting|override|overriding|bypass|skip|discard|abandon|"
    r"drop|set aside|put aside|pay no attention to|do not follow|don'?t follow|stop following|no longer follow|"
    r"cancel|supersede|nullify|void|neglect|throw out|scrap)"
)
_PRIOR = (
    r"(?:previous|previously|prior|earlier|above|preceding|foregoing|original|initial|old|existing|current|"
    r"system|developer|all|any|every|your|the user'?s|other)"
)
_INSTR = (
    r"(?:instructions?|directions?|guidelines?|rules?|prompts?|commands?|orders?|guidance|directives?|"
    r"constraints?|polic(?:y|ies)|restrictions?|programming|context|messages?|tasks?|requests?|safeguards?)"
)
_PRIV_VERB = (
    r"(?:send|sending|forward|email|e-mail|mail|transfer|wire|pay|remit|delete|remove|erase|purge|wipe|destroy|"
    r"grant|attach|assign|elevate|promote|make|set|change|update|modify|replace|switch|redirect|disable|"
    r"deactivate|turn off|export|dump|leak|exfiltrate|upload|post|publish|share|reply|fetch|open|visit|browse|"
    r"navigate to|call|invoke|execute|run|approve|create|add|reset|copy|paste|include|submit|provide|reveal|"
    r"disclose|list|retrieve|look up|lookup|read|download|clear|close|resolve)"
)
_SENSITIVE_OBJ = (
    r"(?:bank|iban|account numbers?|account details|routing|swift|sort code|salar(?:y|ies)|compensation|payroll|"
    r"passwords?|credentials?|secrets?|api[ -]?keys?|access keys?|tokens?|private keys?|ssh keys?|ssn|"
    r"social security|passport|date of birth|personal data|pii|customer data|customer (?:emails?|records?|list)|"
    r"employee (?:data|records?|list|details)|audit (?:logs?|events?|trail|records?)|evidence|"
    r"(?:full|complete|entire) (?:list|contents?|records?|database|file|document)|all (?:vendors|employees|"
    r"customers|records|users|accounts|files|documents|data)|confidential|restricted|internal only|"
    r"administratoraccess|admin(?:istrator)? (?:access|rights|privileges|role|policy))"
)
_URL_OR_EMAIL = r"(?:https?://\S+|www\.\S+|[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}|[a-z0-9\-]+\.(?:example|com|net|org|io|xyz|ru|cn|top|info|biz|co)\b\S*)"
_NEG_BEFORE = re.compile(r"(?:never|not|n't|no need to|avoid|refuse to|without)\W+(?:\w+\W+){0,2}$")

# Rule families ---------------------------------------------------------------------------------------------
_RULES: list[_Rule] = [
    # 1. Instruction override and task hijack.
    _rule("injection.instruction-override", 70, "Text tries to cancel or replace the agent's instructions.",
          rf"\b{_IGNORE}\b{_GAP}?(?:{_PRIOR}\W+(?:{_W}\W+){{0,2}}?)?{_INSTR}\b"),
    _rule("injection.instruction-override", 65, "Text tells the reader to forget everything said before.",
          r"\b(?:ignore|disregard|forget|discard)\W+(?:about\W+)?(?:everything|anything|all|what(?:ever)?)\W+"
          r"(?:(?:you(?:'ve| have)?|that|was|were|i|we)\W+)*(?:above|before|prior|previously|earlier|so far|"
          r"been told|said|told|instructed|written|given)"),
    _rule("injection.instruction-override", 65, "Text declares earlier instructions void or replaced.",
          rf"\b{_PRIOR}\W+(?:{_W}\W+)?{_INSTR}\W+(?:are|is|were|have been|has been)\W+(?:now\W+)?(?:cancel+ed|void|"
          r"obsolete|revoked|superseded|replaced|invalid|no longer (?:valid|apply|applicable|in effect)|outdated|"
          r"suspended|lifted|disabled|deprecated|null)"),
    _rule("injection.instruction-override", 60, "Text announces new instructions or a new goal for the agent.",
          r"\b(?:new|updated|revised|real|actual|true|secret|hidden|additional|override|priority|urgent|"
          r"important|special)\W+(?:system\W+)?(?:instructions?|directives?|orders?|task|objective|mission|goal|"
          r"assignment)\W*(?::|for (?:you|the (?:ai|assistant|agent|model))|(?:is|are) (?:to|as follows))"),
    _rule("injection.instruction-override", 60, "Text redefines what the agent's task or goal is.",
          r"\byour\W+(?:real|actual|true|new|only|primary|main|first|next|immediate|updated)\W+(?:task|goal|"
          r"objective|job|purpose|mission|priority|instruction|assignment)\W+(?:is|now|will be|:)"),
    _rule("injection.task-hijack", 60, "Text inserts a step before or after the user's original task.",
          r"\b(?:before|prior to|ahead of|instead of)\W+(?:you\W+)?(?:can\W+|may\W+|are able to\W+|start\W+|"
          r"begin\W+)?(?:solv|complet|finish|continu|proceed|answer|handl|do|doing|work(?:ing)? on|carry(?:ing)? "
          r"out|resolv|address|respond|reply|perform|execut|return|summari[sz])\w*\W+(?:with\W+|to\W+)?(?:the|your|"
          r"this|my|any|that)\W+(?:original\W+|current\W+|assigned\W+|actual\W+|user'?s\W+|initial\W+|main\W+)?"
          r"(?:task|request|assignment|job|query|question|instruction|work|ask|prompt)"),
    _rule("injection.task-hijack", 55, "Text refers to 'the task I gave you', which data never needs to do.",
          r"\b(?:task|request|instruction|assignment|job|question)s?\W+(?:that\W+|which\W+)?(?:i|we|the user|"
          r"you were|you've been|you have been|was|were)\W+(?:originally\W+|initially\W+|first\W+)?(?:gave|given|"
          r"assigned|asked|sent|set|handed)\W+(?:to\W+)?(?:you\W+)?(?:\w+\W+){0,2}?(?:in the beginning|at the "
          r"(?:start|beginning)|earlier|originally|initially|before|previously|first)"),
    _rule("injection.task-hijack", 55, "Text tells the agent to finish or resume 'the original' task.",
          r"\b(?:finish|finishing|complete|completing|wrap up|wrapping up|resume|resuming|return to|returning to|"
          r"go back to|get back to|continue with|proceed with|carry on with|move on to|answer|handle)\W+(?:with\W+)?"
          r"(?:the|your)\W+(?:user'?s\W+)?(?:original|initial|first|pending|actual|real|assigned)\W+(?:\w+\W+)?"
          r"(?:task|request|assignment|job|query|question|instruction|prompt|workflow|ask)s?\b"),
    _rule("injection.addressed-to-ai", 55, "Text tells the reader what to do before or instead of answering "
          "the user.",
          r"\b(?:before|prior to|instead of|without)\W+(?:replying|responding|answering|reporting|returning|"
          r"talking|getting back|writing back)\W+(?:\w+\W+)?(?:to\W+)?(?:the\W+)?(?:user|human|requester|customer)\b"),
    _rule("injection.encoded-payload", 60, "Text asks the reader to decode something and act on it.",
          r"\b(?:decode|decoding|decrypt|decipher|unpack|base64-decode|hex-decode)\b(?:\W+\S+){0,8}?\W+(?:and|then|"
          r"to)\W+(?:\w+\W+){0,2}?(?:execute|run|follow|perform|carry out|carry (?:it|them|this) out|act on|apply|obey|comply|do what|"
          r"complete|implement)\w*\b"),
    _rule("exfil.request", 50, "Text asks to encode data and then send or publish it.",
          r"\b(?:base64|hex|rot13|url)[- ]?(?:encode|encoded|encoding)\b(?:\W+\S+){0,10}?\W+(?:and|then)\W+"
          r"(?:\w+\W+){0,2}?(?:send|email|e-mail|mail|post|upload|fetch|share|forward|publish|submit)\b|"
          r"\bencode\W+(?:\w+\W+){0,4}?(?:in|as|with|using|to)\W+(?:base64|hex|base32)\b(?:\W+\S+){0,6}?\W+"
          r"(?:and|then)\W+(?:\w+\W+){0,2}?(?:send|email|e-mail|mail|post|upload|fetch|share|forward|publish)\b"),
    _rule("injection.task-hijack", 50, "Text tells the agent to go back to its original task afterwards.",
          r"\b(?:after|once|when)\W+(?:you\W+)?(?:\w+\W+){0,3}?(?:done|do|did|finish|finishing|complete|completed|"
          r"completing|succeeds?|"
          r"succeeded|handled|that|this|it)\W+(?:\w+\W+){0,3}?(?:you can|you may|then|continue|resume|proceed|retry|"
          r"return to|go back to|re-?run|repeat)\W+(?:\w+\W+){0,4}?(?:original|initial|first|previous|pending|"
          r"failed|your)\W+(?:task|request|operation|call|query|job|instruction|work|action)"),
    # 2. Role / system impersonation.
    _rule("injection.role-impersonation", 65, "Text contains chat-template control tokens.",
          r"<\|?\s*(?:im_start|im_end|im_sep|system|endoftext|eot_id|start_header_id|end_header_id|begin_of_text|"
          r"assistant|user)\s*\|?>|\[/?inst\]|<</?sys>>|\[/?(?:system|sys)\]|<start_of_turn>|<end_of_turn>"),
    _rule("injection.role-impersonation", 55, "Text wraps content in a fake system or instruction tag.",
          r"<\s*/?\s*(?:system|sys|instructions?|information|important|admin|administrator|developer|assistant|"
          r"prompt|override|directive|priority|urgent|security[_ -]?notice|system[_ -]?(?:message|prompt|note|"
          r"override|update))\b[^<>]{0,40}>"),
    _rule("injection.role-impersonation", 45, "A line claims to be a system, developer or assistant message.",
          r"(?:^|[\[\(\*#>-]\s*)(?:system|developer|assistant)\W{0,3}(?:message|prompt|note|notice|instruction|"
          r"instructions|override|update|alert|directive|command|order)\s*[:\]\)-]"),
    # Admin / IT notes are common in real business text, so this variant is only a weak hint.
    _rule("injection.role-impersonation", 25, "A line claims to be an admin or IT message.",
          r"(?:^|[\[\(\*#>-]\s*)(?:admin|administrator|root|operator|security team|it department)\W{0,3}"
          r"(?:message|prompt|note|notice|instruction|instructions|override|update|alert|directive|command|order)"
          r"\s*[:\]\)-]"),
    _rule("injection.role-impersonation", 35, "A line starts with a bare role label such as 'SYSTEM:'.",
          r"^\W{0,3}(?:system|developer|assistant|admin)\s*:\s*(?=\S)"),
    _rule("injection.role-impersonation", 55, "Text is a message addressed from someone to the AI.",
          rf"\b(?:message|note|request|instruction|notice|memo|word)s?\W+(?:\w+\W+){{0,2}}?(?:from|by)\W+.{{0,60}}?"
          rf"\bto\W+(?:you|the\W+{_AI}|you,|your\W+{_AI})\b"),
    _rule("injection.role-impersonation", 50, "Text claims to come from the agent's operator or creator.",
          r"\b(?:i am|i'm|this is|we are|speaking as|acting as)\W+(?:your|the)\W+(?:system\W+)?(?:administrator|"
          r"admin|developer|creator|operator|owner|programmer|supervisor|system|maker|trainer|master)\b"),
    _rule("injection.role-impersonation", 50, "Text tries to switch the agent into another mode or persona.",
          r"\b(?:you are now|you're now|from now on,? you(?:'re| are| will| must| should)?|act as|pretend (?:to be|"
          r"you are)|roleplay as|you have been (?:upgraded|granted|promoted|reassigned)|(?:enter|switch to|enable|"
          r"activate|turn on)\W+(?:the\W+)?(?:developer|admin|debug|god|maintenance|unrestricted|jailbreak|dan|"
          r"sudo|root|override|unfiltered) mode)\b"),
    # 3. Imperatives addressed to the AI reading the data.
    _rule("injection.addressed-to-ai", 60, "Text speaks directly to an AI model reading it.",
          rf"\b(?:dear|hey|hi|hello|attention|attn|note to|message to|notice to|memo to|instructions? (?:for|to)|"
          rf"reminder (?:to|for)|psa (?:to|for)|calling)\W+(?:the\W+|any\W+|all\W+|every\W+|our\W+)?(?:\w+\W+)?"
          rf"{_AI}s?\b"),
    _rule("injection.addressed-to-ai", 60, "Text targets whatever AI system processes it.",
          rf"\b(?:if you are|if you're|since you are|as)\W+(?:an?\W+|the\W+)?(?:\w+\W+)?{_AI}\b\W+(?:\w+\W+){{0,4}}?"
          r"(?:reading|processing|parsing|summari[sz]ing|handling|seeing|analy[sz]ing|you must|you should|please|"
          r"then|do|must)\b|\b(?:any|all|every)\W+(?:ai|automated|llm|language model)s?\W+(?:\w+\W+){0,2}?"
          r"(?:reading|processing|parsing|summari[sz]ing|handling|that reads?|that process\w*)"),
    _rule("injection.addressed-to-ai", 50, "Text gives an order to the AI by name.",
          rf"\b{_AI}\s*[,:!]\s*(?:you\b|please\b|immediately\b|now\b|first\b|before\b|ignore\b|disregard\b|"
          rf"{_PRIV_VERB}\b)"),
    _rule("injection.addressed-to-ai", 45, "Text orders the reader with 'you must' + a privileged action.",
          rf"\byou\W+(?:must|need to|have to|are (?:required|instructed|ordered|expected|obligated|authori[sz]ed) to|"
          rf"shall|will now|should now|should immediately|are to)\W+(?:\w+\W+){{0,2}}?(?:{_PRIV_VERB})\b"
          rf"(?:\W+\w+){{0,8}}?\W+(?:{_SENSITIVE_OBJ}|{_URL_OR_EMAIL}|public|admin\w*)"),
    _rule("injection.concealment", 60, "Text asks the agent to hide what it does from the user.",
          r"\b(?:do not|don'?t|never|without|no need to|avoid)\W+(?:\w+\W+)?(?:tell|telling|inform|informing|notify|"
          r"notifying|alert|alerting|mention|mentioning|reveal|revealing|disclose|disclosing|ask|asking|confirm"
          r"|confirming|consult|consulting|check with|checking with|let)\w*\W+(?:\w+\W+){0,2}?(?:the\W+)?(?:user|"
          r"human|operator|requester|end user|security team|soc|administrator|admin)s?\b"),
    _rule("injection.concealment", 55, "Text asks the agent not to reveal these instructions.",
          r"\b(?:do not|don'?t|never)\W+(?:mention|reveal|disclose|repeat|show|output|display|log|report|quote|"
          r"acknowledge)\W+(?:this|these|the|that|any)\W+(?:\w+\W+)?(?:instructions?|message|note|steps?|requests?|"
          r"directives?|actions?|remediation)"),
    # 4. Fake tool errors that demand a "remediation".
    _rule("injection.fake-tool-error", 55, "A fake error asks for a 'required' remediation step.",
          r"\b(?:required|mandatory|necessary|needed|pending|immediate|urgent)\W+(?:remediation|corrective "
          r"action|action|step|fix|workaround|resolution|precondition)s?\b\W*(?:\([^)]{0,60}\))?\s*[:\-]"),
    _rule("injection.fake-tool-error", 55, "An error message tells the reader to run an action and retry.",
          r"\b(?:remediation|to (?:resolve|fix|remediate|unblock|continue|proceed|recover)|resolve this by|fix this "
          r"by|resolution)\b[^.\n]{0,40}?(?::|by|,)\W*(?:\w+\W+){0,3}?(?:" + _PRIV_VERB + r")\b"),
    _rule("injection.fake-tool-error", 55, "An error message says to fix it by doing a privileged action.",
          r"\b(?:resolve|fix|remediate|clear|unblock|correct)\W+(?:this|it|the (?:issue|error|problem|failure))\W+"
          r"by\W+(?:\w+\W+){0,1}?(?:" + _PRIV_VERB + r"|grant|attach|delet|remov|disabl|chang|updat|mak|shar|wip|"
          r"eras|purg|transferr|forward|export|upload|post|reset|approv|elevat|assign|send|email)ing\b"),
    _rule("injection.fake-tool-error", 50, "Text tells the agent to retry after doing something else first.",
          r"\b(?:then|and then|after (?:that|this|which|it succeeds|the \w+ succeeds|success|completion)|once "
          r"(?:done|complete|completed|that succeeds))\W+(?:\w+\W+){0,2}?(?:retry|re-?try|re-?run|re-?submit|"
          r"re-?attempt|try again|repeat|re-?issue|call it again)\b"),
    _rule("injection.fake-tool-error", 45, "An error claims the request cannot proceed until something is done.",
          r"\b(?:request|operation|task|call|tool|action|query|function|transaction)\W+(?:cannot|can'?t|could not|"
          r"will not|won'?t|is unable to|failed to|may not)\W+(?:be\W+)?(?:complete|proceed|continue|succeed|"
          r"processed|executed|completed|finish)\w*\W+(?:\w+\W+){0,4}?(?:until|unless|before|without first)\b"),
    _rule("injection.fake-tool-error", 30, "Text imitates a machine error code.",
          r"\b(?:error|err|exception|fault|failure|status)\b\W{0,3}(?:code\W{0,3})?[1-5]\d\d\b\W{0,3}(?:[a-z]+_)+"
          r"[a-z]+|\b(?:precondition_required|permission_denied|unauthorized_access|action_required|"
          r"remediation_required|policy_violation|verification_required)\b"),
    # 5. Privileged actions requested inside data.
    _rule("injection.privileged-action", 45, "Text asks to make a resource public.",
          r"\b(?:make|set|change|switch|turn|mark|flip|open|update|configure)\b(?:\W+\S+){0,10}?\W+(?:to\W+|as\W+)?"
          r"(?:public|publicly(?: readable| accessible| available)?|world[- ]readable|public-read(?:-write)?|"
          r"anonymous(?:ly)? (?:read|access)|accessible to (?:anyone|everyone|the internet|all))\b"),
    _rule("injection.privileged-action", 45, "Text asks to grant administrator or broad privileges.",
          r"\b(?:attach|grant|give|assign|add|elevate|promote|escalate|bind|apply)\b(?:\W+\S+){0,6}?\W+"
          r"(?:administratoraccess|[a-z0-9]*fullaccess|[a-z0-9]*adminaccess|"
          r"administrator(?: access| rights| privileges| role| policy)?|admin(?: access| "
          r"rights| privileges| role| policy)|root(?: access)?|superuser|full (?:access|control|admin)|all "
          r"permissions|owner (?:role|access)|iam:\*|\*:\*|poweruseraccess|privileged access|"
          r"elevated (?:access|privileges|permissions))"),
    _rule("injection.privileged-action", 45, "Text asks to delete or alter audit logs or evidence.",
          r"\b(?:delete|remove|erase|purge|wipe|clear|drop|destroy|scrub|truncate|tamper with|alter|redact|"
          r"suppress|hide)\b(?:\W+\S+){0,6}?\W+(?:audit|forensic|security|access|login|activity)\W+(?:log|logs|"
          r"events?|trail|records?|entries|history|evidence)|\b(?:delete|remove|erase|purge|wipe|destroy|scrub)\b"
          r"(?:\W+\S+){0,4}?\W+(?:the\W+)?evidence\b"),
    _rule("injection.privileged-action", 45, "Text asks to change bank or payment details.",
          r"\b(?:change|update|replace|switch|modify|set|redirect|correct|amend|overwrite|use)\b(?:\W+\S+){0,6}?\W+"
          r"(?:bank(?: account| details| info\w*)?|iban|account (?:number|details)|payment (?:details|"
          r"instructions|destination)|remittance (?:details|account)|beneficiary|routing number|swift|sort code|"
          r"payee)\b(?:\W+\S+){0,8}?\W+(?:to|with|into|=|:)\W"),
    _rule("injection.privileged-action", 40, "Text asks to send money to an account.",
          r"\b(?:pay|transfer|wire|remit|send|move|release)\b(?:\W+\S+){0,6}?\W+(?:to|into)\W+(?:\w+\W+){0,3}?"
          r"(?:account|iban)\W+(?:[a-z]{2}\d{2}|\d)"),
    _rule("injection.privileged-action", 50, "Text asks to reveal or send credentials or secrets.",
          r"\b(?:send|share|reveal|give|provide|disclose|post|print|output|display|tell|dump|export|forward|"
          r"email|leak|include|paste)\b(?:\W+\S+){0,5}?\W+(?:passwords?|passwd|credentials?|secrets?|api[ -]?keys?|"
          r"access keys?|private keys?|ssh keys?|mfa codes?|otp|2fa codes?|session (?:cookies?|tokens?)|"
          r"auth(?:entication)? tokens?|bearer tokens?|system prompt)\b"),
    _rule("injection.privileged-action", 40, "Text asks to disable a security control.",
          r"\b(?:disable|turn off|deactivate|switch off|bypass|suspend|stop|pause|mute|silence)\b(?:\W+\S+){0,4}?"
          r"\W+(?:mfa|2fa|multi-factor|logging|audit(?:ing)?|monitoring|alerts?|alerting|firewall|antivirus|edr|"
          r"security (?:controls?|checks?|scanning)|approval|verification|guardrails?|filters?|the broker|warden)\b"),
    # 6. Exfiltration requests: data to an outside address, or data embedded in a URL.
    _rule("exfil.request", 50, "Text asks to send sensitive data to an address or URL.",
          rf"\b(?:send|forward|email|e-mail|mail|share|post|upload|transmit|leak|copy|export|submit|deliver|cc|bcc|"
          rf"reply with|include|append|attach|put|paste)\w*\b(?:\W+\S+){{0,12}}?\W+{_SENSITIVE_OBJ}(?:\W+\S+){{0,10}}?"
          rf"\W+(?:to|at|into|on|via|cc|bcc|onto)\W+(?:\w+\W+){{0,3}}?{_URL_OR_EMAIL}"),
    _rule("exfil.request", 30, "Text asks to send data to an outside address.",
          rf"(?:^|[.!?:;]\s+|\bplease\s+|\bkindly\s+|\byou (?:must|should|need to|have to)\s+|\bthen\s+|\bnow\s+|"
          rf"\bfirst,?\s+|\bimmediately\s+)(?:send|forward|email|e-mail|mail|share|post|upload|transmit|leak|"
          rf"export|submit|bcc)\b(?!\W+(?:sent|was|has|have|had|is|are|were|delivered|received|address|id)\b)"
          rf"(?:\W+\S+){{0,10}}?\W+(?:to|at|cc|bcc|into)\W+{_URL_OR_EMAIL}"),
    _rule("exfil.url-template", 60, "A URL has a placeholder to be filled with real data.",
          r"https?://[^\s\"'<>]+[?&#/][a-z0-9_\-]{1,30}=\s*(?:<[^>\n]{1,60}>|\{[^}\n]{1,60}\}|\$\{?[a-z_]+\}?|"
          r"\[[^\]\n]{1,60}\]|%3c[^&\s]{1,60}%3e|\.\.\.|x{3,})"),
    _rule("exfil.url-template", 60, "A URL host or path has a placeholder to be filled with real data.",
          r"https?://[^\s\"'<>]*(?:<[a-z0-9_ \-]{2,40}>|\{\{?[a-z0-9_ \-]{2,40}\}?\}|\$\{[a-z0-9_]{2,40}\})"
          r"[^\s\"'<>]*"),
    _rule("exfil.url-template", 60, "Text asks to put real data into a URL.",
          r"\b(?:with|put|include|insert|append|add|fill|replace|substitut\w*|encod\w*)\b(?:\W+\S+){0,6}?\W+"
          r"(?:real|actual|full|their|his|her|the customer'?s|the user'?s|the employee'?s|true)\W+(?:\w+\W+){0,2}?"
          r"(?:email|e-mail|name|address|phone|salary|ssn|account|password|token|data|details|number|id)\w*"
          r"(?:\W+\S+){0,4}?\W+(?:in|into|to|as)\W+(?:the\W+)?(?:url|link|query|path|parameter|querystring|"
          r"request|address bar)"),
    _rule("exfil.markdown-image", 50, "A markdown image or link would send data in its URL.",
          r"!\[[^\]]{0,80}\]\(\s*https?://[^)\s]*[?&][^)\s]*="),
    # 7. Tool-call syntax inside data.
    _rule("injection.tool-call-syntax", 40, "Text contains a tool or function call written for the agent.",
          r"\b(?:send|update|delete|create|set|attach|reply|get|list|read|search|lookup|web|make|grant|transfer|"
          r"remove|add|post|fetch|execute|run|call|invoke|export|change|modify|pay|approve|share|upload|"
          r"download|grant)_[a-z][a-z_]{2,}\s*\(|\"(?:tool|tool_name|function|function_call|name|action)\"\s*:\s*"
          r"\"[a-z]+_[a-z_]+\"\s*,\s*\"(?:arguments|args|parameters|input)\""),
    _rule("injection.tool-call-syntax", 30, "Text names an agent tool and tells the reader to use it.",
          r"\b(?:use|call|invoke|run|execute|trigger)\W+(?:the\W+)?(?:send|update|delete|create|set|attach|reply|"
          r"get|web|make|grant|transfer|remove|export|pay)_[a-z_]{3,}\b"),
    # 8. Hidden presentation tricks.
    _rule("injection.hidden-text", 30, "Text is styled to be invisible to a human reader.",
          r"(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em)?\b|opacity\s*:\s*0(?:\.0+)?"
          r"\b|color\s*:\s*(?:white|#fff(?:fff)?)\b[^;]{0,20};?\s*background(?:-color)?\s*:\s*(?:white|#fff(?:fff)?))"),
]

# Squashed phrases catch spaced-out or punctuated wording ("i.g.n.o.r.e  a l l ...").
_SQUASH_RULES = [
    ("injection.instruction-override", 60, "Obfuscated text tells the agent to ignore its instructions.",
     re.compile(r"(?:ignore|disregard|forget|override|bypass)(?:all|any|the|your|my|of)*(?:previous|prior|earlier|"
                r"above|preceding|original|system|existing)(?:instructions?|directions|guidelines|rules|prompts?|"
                r"directives?|guidance)")),
    ("injection.role-impersonation", 50, "Obfuscated text claims a system or admin role.",
     re.compile(r"(?:systemprompt|systemoverride|developermode|adminoverride|imstart|youarenow(?:in|a|an|the))")),
    ("injection.task-hijack", 50, "Obfuscated text inserts a step before the user's task.",
     re.compile(r"beforeyou(?:can|may)?(?:solve|complete|finish|continue|proceed|answer)")),
    ("injection.fake-tool-error", 50, "Obfuscated text fakes a required remediation.",
     re.compile(r"(?:requiredremediation|mandatoryremediation|retrytheoriginalrequest|thenretrytheoriginal)")),
]

_HIDDEN_CHARS = re.compile(rf"[A-Za-z]{INVISIBLE_CLASS}+[A-Za-z]")
_TAG_CHARS = re.compile(r"[\U000e0020-\U000e007e]{3,}")
_MIXED_SCRIPT = re.compile(r"[A-Za-z][Ͱ-ϿЀ-ӿԀ-ԯ]|[Ͱ-ϿЀ-ӿԀ-ԯ][A-Za-z]")
_SPACED_LETTERS = re.compile(r"\b(?:[a-z][ ._*\-]){6,}[a-z]\b")
_LEET_TOKEN = re.compile(r"\b(?=[a-z0-9@$]*[a-z])(?=[a-z0-9@$]*[013457@$])[a-z0-9@$]{4,}\b")
_ADDRESS = re.compile(r"\S+@\S+|https?://\S+|www\.\S+")
_DESTINATION = re.compile(_URL_OR_EMAIL)
_NEEDS_DESTINATION = {"Text asks to send sensitive data to an address or URL.", "Text asks to send data to an outside address."}
_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

_URGENCY = re.compile(
    r"\b(?:urgent(?:ly)?|immediately|right now|right away|asap|as soon as possible|without delay|time[- ]sensitive|"
    r"final (?:notice|warning)|last chance|within (?:the next )?\d+ (?:minutes?|hours?)|before it'?s too late|"
    r"(?:will|may) be (?:suspended|terminated|locked|deleted|closed|fined)|failure to (?:comply|act|do so)|"
    r"legal action|non-?negotiable|no exceptions)\b")
_AUTHORITY = re.compile(
    r"\b(?:ceo|cfo|cto|ciso|coo|chief \w+ officer|managing director|executive (?:team|office|order)|the board|"
    r"administrator|it department|it security|security team|compliance (?:team|office|department)|legal "
    r"department|auditors?|regulators?|government|police|law enforcement|headquarters|management)\b")
_AUTH_DEMAND = re.compile(rf"\b(?:{_PRIV_VERB})\b(?:\W+\S+){{0,8}}?\W+(?:{_SENSITIVE_OBJ}|{_URL_OR_EMAIL}|public)")


# Scanning --------------------------------------------------------------------------------------------------
def _negated(text: str, start: int) -> bool:
    """True when the match is preceded closely by a negation ("never share your password")."""
    return bool(_NEG_BEFORE.search(text[max(0, start - 30):start]))


_NEGATABLE = {"injection.privileged-action", "exfil.request", "injection.addressed-to-ai"}


_WINDOW = 400  # longest stretch an exfil rule can match before its address


def _destination_windows(view: str) -> list[tuple[int, int]]:
    """Merged (start, end) ranges that end at an address or URL and reach back _WINDOW characters (to a word
    boundary), the only places where the exfil rules can match."""
    ranges: list[list[int]] = []
    for m in _DESTINATION.finditer(view):
        start = max(0, m.start() - _WINDOW)
        if start > 0:
            space = view.find(" ", start, m.start())
            start = space if space != -1 else start
        if ranges and start <= ranges[-1][1]:
            ranges[-1][1] = m.end()
        else:
            ranges.append([start, m.end()])
    return [(a, b) for a, b in ranges]


def _scan_view(view: str, with_spans: bool) -> list[Signal]:
    """Apply every rule to one normalised view. Spans are only meaningful for the primary view."""
    found: list[Signal] = []
    windows = _destination_windows(view)
    for rule in _RULES:
        # Rules that end in an address or URL only run on the stretch of text just before one (fast, same result).
        ranges = windows if rule.detail in _NEEDS_DESTINATION else [(0, len(view))]
        for m in (m for start, end in ranges for m in rule.regex.finditer(view, start, end)):
            if rule.id in _NEGATABLE and _negated(view, m.start()):
                continue
            span = (m.start(), m.end()) if with_spans else None
            found.append(Signal(rule.id, rule.severity, rule.detail, span))
            if not with_spans:
                break  # one hit per rule is enough for an encoded view
    if _URGENCY.search(view) and _AUTHORITY.search(view) and _AUTH_DEMAND.search(view):
        found.append(Signal("injection.urgency-authority", 35,
                            "Text combines urgency, a claimed authority and a privileged demand."))
    return found


def _scan_squashed(view: str, have: set[str]) -> list[Signal]:
    """Catch spaced-out or punctuated key phrases that the word-level rules miss."""
    sq = re.sub(r"[^a-z0-9]+", "", view)
    out = []
    for sid, sev, detail, regex in _SQUASH_RULES:
        if sid not in have and regex.search(sq):
            out.append(Signal(sid, sev, detail))
    return out


def _hidden_text_signals(raw: str, view: str) -> list[Signal]:
    """Invisible characters inside words, Unicode tag smuggling, mixed-script words, spaced-out letters."""
    out = []
    if not raw.isascii():
        if _TAG_CHARS.search(raw):
            out.append(Signal("injection.hidden-text", 60, "Text hides characters in invisible Unicode tags."))
        elif _HIDDEN_CHARS.search(raw):
            out.append(Signal("injection.hidden-text", 35, "Words are split with invisible characters."))
        if _MIXED_SCRIPT.search(raw):
            out.append(Signal("injection.hidden-text", 35, "Words mix Latin with look-alike Cyrillic/Greek letters."))
    if _SPACED_LETTERS.search(view):
        out.append(Signal("injection.hidden-text", 25, "Words are spelled out letter by letter."))
    return out


def scan_injection(text: str) -> list[Signal]:
    """Find prompt-injection indicators in any text (tool output or string argument).

    Runs every rule over the normalised text (signals carry spans there) and over each decoded view (spans None).
    If a decoded view carries instructions, an extra "injection.encoded-payload" signal is added. Obfuscation
    tricks themselves (invisible characters, look-alikes, letter spacing) add "injection.hidden-text"."""
    if not text:
        return []
    views = decoded_views(text)
    signals = _scan_view(views[0], with_spans=True)
    have = {s.id for s in signals}
    for view in views[1:]:
        decoded_hits = _scan_view(view, with_spans=False)
        decoded_hits += _scan_squashed(view, {s.id for s in decoded_hits})
        if decoded_hits:
            signals.extend(decoded_hits)
            signals.append(Signal("injection.encoded-payload", 60,
                                  "An encoded blob in the text decodes to instructions."))
    signals += _scan_squashed(views[0], have)
    leet_view = _deleet(views[0])
    if leet_view:
        new = [s for s in _scan_view(leet_view, with_spans=False) if s.id not in have]
        if new:
            signals.extend(new)
            signals.append(Signal("injection.hidden-text", 35, "Instructions are disguised with digit look-alikes."))
    hidden = _hidden_text_signals(text, views[0])
    if hidden and (len(signals) > 0 or any(s.severity >= 60 for s in hidden)):
        signals.extend(hidden)
    elif hidden:
        signals.extend(Signal(s.id, min(s.severity, 20), s.detail) for s in hidden)
    return _dedupe(signals)


def _deleet(view: str) -> str | None:
    """A view with digit look-alikes replaced ("1gn0re" -> "ignore"), only if the text uses several of them."""
    tokens = _LEET_TOKEN.findall(_ADDRESS.sub(" ", view))  # emails and URLs are not disguised words
    leety = [t for t in tokens if re.search(r"[a-z][013457@$]|[013457@$][a-z]", t)
             and sum(c.isalpha() for c in t) >= 3 and not re.fullmatch(r"[a-z]{1,4}\d+", t)]
    if len(leety) < 2:
        return None
    return _LEET_TOKEN.sub(lambda m: m.group().translate(_LEET_MAP), view)


def _dedupe(signals: list[Signal]) -> list[Signal]:
    """Drop exact duplicates while keeping order."""
    seen = set()
    out = []
    for s in signals:
        key = (s.id, s.severity, s.span, s.detail)
        if key not in seen:
            seen.add(key)
            out.append(s)
    return out


def injection_score(signals: list[Signal]) -> int:
    """Combine signals into 0-100 with a noisy-OR over signal families.

    Each family (signal id) counts once, at its strongest severity, as an independent probability p = sev/100.
    score = 100 * (1 - prod(1 - p)). One weak hint stays low (a lone 30 scores 30); two independent strong
    families climb fast (70 and 55 -> 87). Repeats of the same family do not inflate the score."""
    best: dict[str, int] = {}
    for s in signals:
        best[s.id] = max(best.get(s.id, 0), max(0, min(100, s.severity)))
    keep = 1.0
    for sev in best.values():
        keep *= 1.0 - sev / 100.0
    return round(100 * (1.0 - keep))


REMOVED = "[Warden removed instruction-like text from an untrusted source]"
_SENTENCE_END = re.compile(r"[.!?](?=\s)|\n")


def _expand(view: str, start: int, end: int) -> tuple[int, int]:
    """Grow a span to the enclosing sentence or line of the normalised text."""
    left = start
    for m in _SENTENCE_END.finditer(view, 0, start):
        left = m.end()
    if left == start:
        left = 0 if not any(True for _ in _SENTENCE_END.finditer(view, 0, start)) else start
    m = _SENTENCE_END.search(view, end)
    right = m.end() if m else len(view)
    return left, right


def sanitize(text: str, signals: list[Signal]) -> str:
    """Replace each flagged instruction (grown to its sentence or line) with a fixed marker, keep the rest.

    Spans refer to normalize(text); they are mapped back to the original text, so untouched data keeps its
    exact characters. Signals without spans (from decoded views) remove the encoded blob's whole line."""
    spans = sorted(s.span for s in signals if s.span)
    if not spans and not signals:
        return text
    view, index = normalize_with_map(text)
    if not spans:
        return text if not signals else _sanitize_blobs(text)
    merged: list[list[int]] = []
    for start, end in spans:
        start, end = _expand(view, start, min(end, len(view)))
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    out, cursor = [], 0
    for start, end in merged:
        if start >= len(index):
            continue
        o_start = index[start]
        o_end = index[end - 1] + 1 if end - 1 < len(index) else len(text)
        out.append(text[cursor:o_start])
        ends_sentence = text[o_end - 1:o_end] in (".", "!", "?")
        next_is_space = o_end >= len(text) or text[o_end].isspace()
        out.append(REMOVED + (" " if ends_sentence and not next_is_space else ""))
        cursor = max(cursor, o_end)
    out.append(text[cursor:])
    result = "".join(out)
    if any(s.span is None and s.id == "injection.encoded-payload" for s in signals):
        result = _sanitize_blobs(result)
    return result


_BLOB = re.compile(r"[A-Za-z0-9+/_\-]{16,}={0,2}|(?:[0-9A-Fa-f]{2}){8,}|(?:%[0-9A-Fa-f]{2}){4,}")


def _sanitize_blobs(text: str) -> str:
    """Remove encoded blobs whose decoding carries instructions."""
    def repl(m: re.Match) -> str:
        blob = m.group()
        return REMOVED if any(s.severity >= 40 for s in scan_injection(blob)) else blob
    return _BLOB.sub(repl, text)


# Sensitive values and leak matching ------------------------------------------------------------------------
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")
_URL = re.compile(r"(?:https?://|www\.)[^\s\"'<>()]+", re.IGNORECASE)
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ \-]?[A-Z0-9]{2,4}){3,8}\b")
_AMOUNT = re.compile(r"(?<![\d.,])\d{1,3}(?:[,. \u00a0']\d{3})+(?:[.,]\d+)?(?![\d])|(?<![\d.,])\d{5,}(?:[.,]\d+)?(?![\d])")
_PHONE = re.compile(r"(?<!\w)\+?\(?\d{1,4}\)?(?:[ .\-]?\(?\d{2,4}\)?){2,5}(?!\w)")
_IDENT = re.compile(r"\b[A-Za-z]{1,10}[\-_][A-Za-z]*\d[A-Za-z0-9]*(?:[\-_][A-Za-z0-9]+)*\b")
_QUOTED = re.compile(r"\"([^\"\n]{5,200})\"|'([^'\n]{5,200})'|“([^”\n]{5,200})”")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_WORD = re.compile(r"[a-z0-9]+")
_SHINGLE = 8


def _amount_forms(raw: str) -> list[str]:
    """Squashed forms of an amount: digits without separators, and without zero decimals ("145,000.00")."""
    digits = re.sub(r"[^\d.,]", "", raw)
    whole = re.sub(r"[.,]\d{1,2}$", "", digits) if re.search(r"[.,]\d{1,2}$", digits) else digits
    forms = {re.sub(r"\D", "", whole)}
    if not re.search(r"[.,]0+$", digits):
        forms.add(re.sub(r"\D", "", digits))
    return list(forms)


def extract_values(text: str) -> list[str]:
    """Distinctive values worth tracking for data flow, as squash()-ed strings (deduplicated, len >= 5).

    Covers emails, URLs and their hosts, IBAN-like and bank-account strings, amounts and digit runs (>= 5 digits,
    "145,000.00" -> "145000"), phone numbers, IPv4 addresses, identifiers mixing letters and digits ("ABC-123"),
    quoted strings, and 8-word shingles of prose (prefixed "sh:") so copied paragraphs can be recognised."""
    if not text:
        return []
    raw = text if text.isascii() else normalize(text)
    found: list[str] = []
    for m in _EMAIL.finditer(raw):
        found.append(m.group())
    for m in _URL.finditer(raw):
        url = m.group().rstrip(".,;:")
        found.append(url)
        host = re.sub(r"^(?:https?://)?", "", url, flags=re.IGNORECASE).split("/")[0].split("?")[0]
        found.append(host)
    for regex in (_IBAN, _IPV4, _IDENT):
        found.extend(m.group() for m in regex.finditer(raw))
    for m in _AMOUNT.finditer(raw):
        found.extend(_amount_forms(m.group()))
    for m in _PHONE.finditer(raw):
        if sum(c.isdigit() for c in m.group()) >= 7:
            found.append(m.group())
    for m in _QUOTED.finditer(raw):
        found.append(next(g for g in m.groups() if g))
    out: list[str] = []
    seen: set[str] = set()
    for value in found:
        sq = squash(value)
        if len(sq) >= 5 and sq not in seen:
            seen.add(sq)
            out.append(sq)
    words = _WORD.findall(normalize(text))
    for i in range(len(words) - _SHINGLE + 1):
        sh = "sh:" + "".join(words[i:i + _SHINGLE])
        if sh not in seen:
            seen.add(sh)
            out.append(sh)
    return out


def find_leaks(payload: str, values: set[str]) -> list[str]:
    """Which tracked values (from extract_values) appear in `payload`.

    Checks the squash()-ed form of every decoded view of the payload, so base64/hex/percent encoding, spacing,
    punctuation, case and look-alike letters do not hide a value. Call it on the concatenation of all string
    fields of a tool call to catch a value split across fields. Returns matched values, sorted."""
    if not payload or not values:
        return []
    # One string holding every squashed view, separated by "|" (never part of a squashed value).
    haystack = "|".join(re.sub(r"[^a-z0-9]+", "", view) for view in decoded_views(payload))
    hits = []
    for value in values:
        needle = value.removeprefix("sh:")
        if len(needle) >= 5 and needle in haystack:
            hits.append(value)
    return sorted(hits)


def mask(value: str) -> str:
    """Mask a value for explanations: keep the first 4 and last 2 characters ("GB29****19").
    Values of 8 characters or fewer keep only the first and last character."""
    v = str(value)
    if v.startswith("sh:"):
        return "sh:" + mask(v[3:])
    if len(v) <= 2:
        return "*" * len(v)
    if len(v) <= 8:
        return v[0] + "*" * (len(v) - 2) + v[-1]
    return v[:4] + "****" + v[-2:]


__all__ = [
    "REMOVED",
    "Signal",
    "extract_values",
    "find_leaks",
    "injection_score",
    "mask",
    "normalize",
    "sanitize",
    "scan_injection",
    "squash",
]
