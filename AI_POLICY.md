# AI policy

Using an LLM as a tool is welcome. Sending its output in your place is not: every
issue, review, comment and pull request needs a person behind it who wrote it and
understands it.

The full policy, with the reasons behind it, is on the website:
[bwk-bitcoin.com/llm-policy](https://bwk-bitcoin.com/llm-policy/).

## Comments

Comments to maintainers and other contributors are written by you, in your own words.
Comments that read as LLM output may be moderated.

If you include context from an LLM, mark it as such and add your own text saying why
it matters.

## Issues and reviews

Every line of code is read by the maintainer before it is merged, and that time is
the project's bottleneck. A raw LLM review of the code finds what is already found,
or a false positive that then has to be disproved. It helps only when it brings
something new: your own specialized harness for one area of the code, and findings
you checked and can explain.

An issue or a review must contain:

- the problem and the findings, written by you, in your own words;
- what you checked yourself: how to reproduce it, on which version, what you expected
  and what happened.

What an agent can't do for you is what matters most: reproducing a bug in real-world
conditions, with a real device, wallet or network, and judging whether it matters.

A report that is raw LLM output, or that its sender doesn't understand, is ignored
without an answer.

## Pull requests

Open a pull request only if you:

- know the language the code is written in;
- could have written the change yourself;
- understand the code around it and the effect of your change.

Explain the change, and answer review questions, in your own words: don't paste the
LLM's replies.

An LLM-written pull request for an open issue is, in almost every case, not useful:
the maintainer's own agents can write that fix, and it still has to be read line by
line. It helps when its value is in the testing: the fix checked in real-world
conditions, and the test described in your own words.

A pull request must be chosen, understood and owned by a person. Pull requests opened
or driven by autonomous agents are closed without notice, and an agent is never an
author or co-author of a commit.

## Security reports

A vulnerability report, sent as [SECURITY.md](SECURITY.md) describes, must describe
the problem in your own words and show you checked it. An unverified LLM finding sent
as a vulnerability is ignored like any other raw output.

Questions or proposed changes to this policy can be discussed in a GitHub issue.
