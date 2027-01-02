# Changelog

## [1.4.0](https://github.com/antoninalewicka/mcplint/compare/v1.3.0...v1.4.0) (2027-01-02)


### Features

* **cli:** add --list-rules, --ignore, stdin support, and clean-run summary ([6e3d481](https://github.com/antoninalewicka/mcplint/commit/6e3d48109b837f4a5ad1e2b87c19bb40e6ff24ea))
* **parser:** support serverUrl/httpUrl fields and Windsurf mcp_config.json ([15e5074](https://github.com/antoninalewicka/mcplint/commit/15e50743a434e7f57cff2323228816c29755f3c7))
* **rules:** add MCP018 for VS Code secret inputs missing password: true ([5137957](https://github.com/antoninalewicka/mcplint/commit/51379574396ea6666ed4a7f1a15b1e5d63b57595))
* **rules:** add MCP019 for legacy SSE transport and update docs ([eb60a71](https://github.com/antoninalewicka/mcplint/commit/eb60a718834881f048bcc2c1b64a0cfb5f122f46))
* **rules:** extend MCP001 to dnx, uv tool run, pnpx, bun x, and npm exec ([bac6866](https://github.com/antoninalewicka/mcplint/commit/bac686688616ff7d810225ec55b5f9b9d685aeb8))
* **rules:** extend MCP007 with Deno -A, --dangerously-*, and TLS/security bypass flags ([6c55a68](https://github.com/antoninalewicka/mcplint/commit/6c55a68bf82adb43a31197dbdf76af09a228f890))
* **rules:** warn on hardcoded HTTP_PROXY/HTTPS_PROXY/ALL_PROXY in MCP010 ([5d4b22e](https://github.com/antoninalewicka/mcplint/commit/5d4b22e9b7fe4a49bbbf17912440027e908ff254))


### Bug Fixes

* **rules:** check env values for URL credentials in MCP011 ([ceed8e7](https://github.com/antoninalewicka/mcplint/commit/ceed8e7536c5629a70f61f1f1f7fc0a2ef9e4edc))
* **rules:** check headers/IPv6 metadata in MCP005 and add bun/deno eval in MCP009 ([66fd250](https://github.com/antoninalewicka/mcplint/commit/66fd250ccaabb12fb7f5cc73c93a78487e437e2b))
* **rules:** close container mount, global flag and sensitive path bypasses ([e7d0ff6](https://github.com/antoninalewicka/mcplint/commit/e7d0ff601e030e17ce713b66975ec5e84babde10))
* **rules:** unwrap env and sudo command wrappers across rules ([f26bbb9](https://github.com/antoninalewicka/mcplint/commit/f26bbb933bdc6072e0765870bbdac1e841e82e4a))

## [1.3.0](https://github.com/antoninalewicka/mcplint/compare/v1.2.1...v1.3.0) (2026-12-30)


### Features

* **config:** add JSON Schema for .mcplint.yaml ([0f41745](https://github.com/antoninalewicka/mcplint/commit/0f417452154dccf89bfbe65dabbf84fb417e8fec))
* **rules:** add MCP014 rule for insecure mcp-remote TLS bypass and vulnerable versions ([8b17fa7](https://github.com/antoninalewicka/mcplint/commit/8b17fa7c3ce30378836d894641377547b4682914))
* **rules:** add MCP015 warning rule for wildcard network bind addresses ([b5511a8](https://github.com/antoninalewicka/mcplint/commit/b5511a805e1aaec3d276cb2054490c51183e662e))
* **rules:** add MCP016 warning rule for wildcard autoApprove and alwaysAllow lists ([adf22e5](https://github.com/antoninalewicka/mcplint/commit/adf22e51613ed3acd5e8f277c0a4732e1d7042ff))
* **rules:** add MCP017 for relative and repo-local executable paths ([6b363d5](https://github.com/antoninalewicka/mcplint/commit/6b363d56e4a21881d54308b505f6fd9c0f2d2207))
* **rules:** detect hardcoded secrets in CLI args flags in MCP003 ([cc91bf6](https://github.com/antoninalewicka/mcplint/commit/cc91bf6f80fe5b128b87f42fac3330a2c723cd23))
* **rules:** extend MCP001 to pnpm dlx, yarn dlx, pipx run, go run and deno run ([38a60c4](https://github.com/antoninalewicka/mcplint/commit/38a60c4ce15cb33dda208379f388c335123f36f6))
* **rules:** extend MCP009 to detect inline-exec flags in npx, node, python, ruby, perl and php ([41b5f83](https://github.com/antoninalewicka/mcplint/commit/41b5f8301d10e1ee37daacdda181d8bec9ffd38e))


### Bug Fixes

* **rules:** downgrade MCP011 to warning for local hosts and dev-default credentials ([ca874eb](https://github.com/antoninalewicka/mcplint/commit/ca874eb61e4edaebbe831454e355510275fc307e))
* **rules:** expand MCP003 false-positive filtering for placeholders, file paths and credential providers ([37d807a](https://github.com/antoninalewicka/mcplint/commit/37d807a3be2c17fbc2ed9a31a4ba40acf93ccfaa))
* **rules:** ignore *Path/*File/*Dir keys and flags in MCP003 ([326ae13](https://github.com/antoninalewicka/mcplint/commit/326ae135dc6f0c6e30c07bd3438eb72350791587))
* **rules:** lower MCP008 to info and skip known OAuth 2.1 and public docs hosts ([50ae99b](https://github.com/antoninalewicka/mcplint/commit/50ae99b7bc9bd5be3093b0457bb913e9d3ee5b03))

## [1.2.1](https://github.com/antoninalewicka/mcplint/compare/v1.2.0...v1.2.1) (2026-12-28)


### Bug Fixes

* **parser:** return clearer error when servers or mcpServers is not a JSON object ([3955093](https://github.com/antoninalewicka/mcplint/commit/395509358f2d890acecd7268d590b6764abaa4c1))
* **rules:** reduce MCP003 and MCP011 false positives on placeholders and key names ([c2027c3](https://github.com/antoninalewicka/mcplint/commit/c2027c3bde036b747ebe5e02819dc5d4a39ad674))

## [1.2.0](https://github.com/antoninalewicka/mcplint/compare/v1.1.2...v1.2.0) (2026-12-28)


### Features

* **rules:** add MCP010 for dangerous environment variables ([25fcc35](https://github.com/antoninalewicka/mcplint/commit/25fcc35d5c94384bcdc0d2c15395e712ccf2fec0))
* **rules:** add MCP011 for hardcoded credentials in URLs ([6998bd1](https://github.com/antoninalewicka/mcplint/commit/6998bd1252c367bb87dded9eee11fa2e40720206))
* **rules:** add MCP012 for sensitive container mounts and host isolation ([413e116](https://github.com/antoninalewicka/mcplint/commit/413e116d2df2429f9ba93316b4abbce5a747e3ff))
* **rules:** add MCP013 for download-and-execute and obfuscated execution ([99ada85](https://github.com/antoninalewicka/mcplint/commit/99ada858917563f9f7272e3716937ec2392649f2))
* support inline JSONC ignore comments ([f39086a](https://github.com/antoninalewicka/mcplint/commit/f39086a85842b3c97199327c17debd1e5ceb2753))

## [1.1.2](https://github.com/antoninalewicka/mcplint/compare/v1.1.1...v1.1.2) (2026-12-26)


### Bug Fixes

* **release:** remove macOS quarantine attribute in Homebrew cask post-install hook ([6184b8b](https://github.com/antoninalewicka/mcplint/commit/6184b8b5d7687676ab8cfef850876ecfc5a8d936))

## [1.1.1](https://github.com/antoninalewicka/mcplint/compare/v1.1.0...v1.1.1) (2026-12-26)


### Bug Fixes

* **ci:** rename GitHub Action to Run mcplint for Marketplace publishing ([f983a77](https://github.com/antoninalewicka/mcplint/commit/f983a77c1ebbfcd0f5ab56e702dd4e84dc7a09aa))

## [1.1.0](https://github.com/antoninalewicka/mcplint/compare/v1.0.0...v1.1.0) (2026-12-26)


### Features

* **ci:** add composite GitHub Action for mcplint ([88c33aa](https://github.com/antoninalewicka/mcplint/commit/88c33aa8f366bb8c76749255b28e577bb9dfd5db))
* **release:** publish Homebrew cask to antoninalewicka/homebrew-tap ([e63bffa](https://github.com/antoninalewicka/mcplint/commit/e63bffa3a7aeb2c4bd904399b20ec0f89780c8b5))
* **sarif:** add helpUri documentation links to SARIF rules ([ddf3986](https://github.com/antoninalewicka/mcplint/commit/ddf39865c60b60ea19091fda03d016c7a717a93f))

## 1.0.0 (2026-12-22)


### Features

* add pre-commit hook manifest and example MCP configs ([3095d40](https://github.com/antoninalewicka/mcplint/commit/3095d40cf2884ad14216c8a351ba7d855e8bf85a))
* **cli:** add mcplint CLI entrypoint with format, config, and fail-on flags ([a6e9fb7](https://github.com/antoninalewicka/mcplint/commit/a6e9fb7043f774ec3b2bb5f4dc176b8038656336))
* **config:** add .mcplint.yaml parser and matching helpers ([515f5f3](https://github.com/antoninalewicka/mcplint/commit/515f5f381fc31391256c13b51d58f99104a54e41))
* **discover:** add automatic MCP config file discovery for CLI targets ([4f06448](https://github.com/antoninalewicka/mcplint/commit/4f0644825209e9c7a968e023579d4b8eb841dadf))
* **format:** add human-readable text output formatter ([85bff7f](https://github.com/antoninalewicka/mcplint/commit/85bff7f0f18fdadce78f71cc65182aadb313f550))
* **format:** add JSON output formatter ([9bc7e7d](https://github.com/antoninalewicka/mcplint/commit/9bc7e7d1404f5ec83feb3c8e8b893b5ab56caa25))
* **format:** add SARIF 2.1.0 output formatter ([39cc8ca](https://github.com/antoninalewicka/mcplint/commit/39cc8ca38d46ad8b7c7773e2ae1ce8ae1954ecba))
* **parser:** add MCP config model and basic JSON parser ([19c8f9e](https://github.com/antoninalewicka/mcplint/commit/19c8f9e691370471e385c34cefa67e6d17fb14d5))
* **parser:** support JSONC input ([4c345df](https://github.com/antoninalewicka/mcplint/commit/4c345df8de31ddacb907a1c57f172fbde840fd75))
* **parser:** track 1-based line numbers for server definitions ([a644fca](https://github.com/antoninalewicka/mcplint/commit/a644fcadc1d7e9a8b44f5ea888895501489624c6))
* **rules:** add All() registry for built-in rules ([29dcafa](https://github.com/antoninalewicka/mcplint/commit/29dcafae9f29319f5eb7288aa4d0911052f4473f))
* **rules:** add MCP001 rule for unpinned npx/uvx/bunx packages ([6e96e98](https://github.com/antoninalewicka/mcplint/commit/6e96e98a3f4c18cfd33213833eb1a1e05dfa3ee7))
* **rules:** add MCP002 rule for unpinned Docker/Podman images ([6cd4a7e](https://github.com/antoninalewicka/mcplint/commit/6cd4a7e4a21c69d61e70511af378af5d494ba5e1))
* **rules:** add MCP003 rule for hardcoded secrets in env and headers ([03b5cb2](https://github.com/antoninalewicka/mcplint/commit/03b5cb258f2b991af9a913eeb3c48db4c6a077af))
* **rules:** add MCP004 rule for unencrypted remote http:// URLs ([d823237](https://github.com/antoninalewicka/mcplint/commit/d823237d8778701eca7801c88883713a92183a4b))
* **rules:** add MCP005 rule for cloud metadata endpoints ([6cee2bd](https://github.com/antoninalewicka/mcplint/commit/6cee2bd62044467aaf8b9d0038c8dfada48d174d))
* **rules:** add MCP006 rule for overly broad filesystem paths ([1e59408](https://github.com/antoninalewicka/mcplint/commit/1e594082023ac732dc4bc3bd59cd914bd1702561))
* **rules:** add MCP007 rule for dangerous execution flags and root volume mounts ([e4c550d](https://github.com/antoninalewicka/mcplint/commit/e4c550dac6cc5816d83ae864ea111dbecd471c33))
* **rules:** add MCP008 warning rule for remote https:// servers without auth headers ([1a7292b](https://github.com/antoninalewicka/mcplint/commit/1a7292bdde001db24ceb84d6486b2b7fceaee33d))
* **rules:** add MCP009 shell wrapper detection rule ([cff9744](https://github.com/antoninalewicka/mcplint/commit/cff97446312bd0d79c6dcebe3ed3b26bf39b6cb3))
* **rules:** add Rule interface, Finding model and deterministic Runner ([1a7aeb7](https://github.com/antoninalewicka/mcplint/commit/1a7aeb76b044e008c7b484d9859797786ed7d46a))
* **rules:** filter runner findings using .mcplint.yaml config ([a36dc1d](https://github.com/antoninalewicka/mcplint/commit/a36dc1d99c048430549b85a58b05f240ac989c4f))


### Documentation

* add terminal demo GIF to README ([503f392](https://github.com/antoninalewicka/mcplint/commit/503f392157b95a1ff77b467db2ec015c580ad075))
