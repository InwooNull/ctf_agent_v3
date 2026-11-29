# GRAM_SETUP — v3를 LG gram에서 24시간 연습(자율 성장) 머신으로 세팅하기

대상 머신: LG gram 15Z90S-GP76ML (Core Ultra 7 155H, RAM 16GB, SSD 여유 ~140GB,
Windows 11 24H2, WSL2 Ubuntu). 사용자는 맥북/다른 PC에서 Chrome 원격 데스크톱으로 접속한다.

배경과 결정 근거: 2026-11-29 Fable·Sonnet·Haiku 3라운드 토론 + 사용자 결정.
- Max 구독으로 무인 24h 운영 (API 키·extra usage 사용 안 함)
- 5시간 창 사용량 70% 상한 (주간도 70%), 신호가 없으면 대기
- 문제는 워게임 사이트에서 자동 수집, 벤치마크(NYU test·Cybench)는 주 1회 평가 전용
- 거버넌스 7파일 불변, 처음 ~4주는 자기수정 OFF (경험 수집 + 기준선 측정만)

---

## 0. 사용자가 직접 하는 것 (한 번)
1. 그램에 Chrome 원격 데스크톱 호스트 설치, PIN 설정, 구글 계정 2단계 인증.
2. 그램에 Claude 데스크톱 앱 설치, Max 계정 로그인.
3. 설치 중 나오는 Windows 관리자 승인(UAC), Ubuntu sudo 비밀번호 입력.
4. 전원: AC 연결 시 절전 "안 함", 덮개 닫을 때 "아무것도 안 함", 배터리 충전 80% 제한.
5. 아래 "CLAUDE.md 연습 레인 문단"을 검토하고 직접 CLAUDE.md에 반영(또는 반영 허락).

## 1단계 — 그램의 Claude에게 붙여 넣을 지시문
Claude 앱 → Code 탭 → 환경 선택기에서 **WSL → Ubuntu** (Ubuntu에 git이 없으면 먼저 Local
세션에서 `wsl -d Ubuntu -- sudo apt-get install -y git` 만 실행). 그리고 아래를 붙여 넣는다.

```text
너는 내 LG gram에서 ctf_agent_v3를 24시간 연습 머신으로 세팅하는 담당이다.
https://github.com/InwooNull/ctf_agent_v3 의 koth-pipeline-promote 브랜치를
~/ctf_agent_v3 에 clone 하고 docs/GRAM_SETUP.md 의 "1단계 작업"을 순서대로 수행하라.
- 나는 원격으로 지켜보며 승인한다. 설치·sudo·Windows 설정 변경 전에 무엇을 왜 하는지 한 줄로 말하라.
- --dangerously-skip-permissions 같은 권한 우회는 쓰지 마라. 비밀번호·토큰을 출력하거나 저장하지 마라.
- 거버넌스 7파일은 절대 수정하지 마라. 각 작업 끝에 결과를 확인하고, 1단계가 끝나면 보고하고 멈춰라.
```

## 1단계 작업 (그램의 Claude가 수행)
1. **점검(읽기 전용)**: Windows 에디션, WSL 버전, Ubuntu 버전·systemd 상태, RAM, 디스크 여유,
   `env | grep -c ANTHROPIC_API_KEY`(0이어야 함), `claude --version`.
2. **기존 GPT 구축물 격리**: `~/ctf-agent`가 있으면 관련 프로세스·systemd 서비스·Windows 작업
   스케줄러 항목을 멈추고 `mv ~/ctf-agent ~/ctf-agent.gpt-draft` (삭제 금지). `~/.claude/settings.json`
   의 statusLine·hooks·MCP 항목을 사용자에게 보여주고 승인받은 것만 남긴다.
3. **기본 도구**: git, python3, python3-venv, build-essential, curl, jq, unzip, ripgrep, tmux.
4. **Docker Engine (WSL 내부, Docker Desktop 아님)**: `/etc/wsl.conf`에 `[boot] systemd=true`,
   Docker 공식 apt 저장소로 docker-ce 설치, `systemctl enable --now docker`. docker 그룹 추가는
   root 동등 권한임을 설명하고 승인받는다.
5. **WSL 자원 (Windows 쪽 `%UserProfile%\.wslconfig`)** — 시작값, 실측 후 조정:
   ```ini
   [wsl2]
   memory=10GB
   processors=10
   swap=8GB
   [experimental]
   autoMemoryReclaim=gradual
   sparseVhd=true
   ```
   `/etc/wsl.conf`의 `[automount]`는 `enabled=false` 또는 필요한 경로만 (무인 솔버가 Windows
   사용자 파일에 닿지 않게). 적용은 `wsl --shutdown` 후 재시작.
6. **clone + 검증**: `sha256sum -c growth/governance_baseline.txt` 7개 OK,
   `python3 -m unittest discover -s tests` 통과(도커 이미지 없는 e2e는 skip 정상).
7. **이미지 빌드 (하나씩, 매번 `df -h`로 디스크 확인)** — FROM 체인 순서. 각 Dockerfile 머리 주석의
   빌드 컨텍스트를 따른다.
   - web: `Dockerfile.web`→0.1, `web2`→0.2, `web3`→0.3
   - misc: `Dockerfile.misc`→0.1, `misc2`…`misc7`→0.2…0.7
   - crypto: `Dockerfile.crypto`→0.1, `crypto2`→0.2
   - rev: `Dockerfile.rev`→0.1, `rev02`→0.2, `rev03`→0.3 (Ghidra)
   - pwn: `Dockerfile.pwn`→0.1, `pwndbg`→0.2, `pwn03`→0.3
   - mlsec: 필요할 때만
   이미지 예산 ~40GB, 빌드 후 `docker builder prune`.
8. **사용량 신호 실측 (무인 운영의 첫 관문)**: `claude -p`(구독 로그인, `--bare` 금지)에서
   `/usage` 또는 stream-json의 rate-limit 이벤트로 5시간·주간 % 와 리셋 시각을 기계적으로 읽을 수
   있는지 확인하고, 읽을 때 모델 토큰을 쓰는지 기록한다. 안 되면 대안(tmux 대화형 세션 + statusLine
   파일)을 시험한다. 결과를 보고한다.
9. **보고 후 정지**: 설치 내역, 디스크 사용량, 테스트 결과, 신호 실측 결과, 남은 사용자 작업.

## 2단계 이후 (1단계 보고를 보고 진행)
- 문제당 사용량 측정(같은 5문제를 `claude -p "/ctf-solve ..."`로 2회씩) → 실행 경로 확정.
- `ops/` 구현: supervisor(문제=프로세스 1개, 실험 JSONL 선기록), usage_gate(70%, fail-closed),
  사이트별 수집기 + `inbox/`, cyber 차단기, Discord 알림, 디스크 청소, 경험 카드(store/practice/
  + SQLite FTS5, verified만 주입), 주간 개선 리포트.
- 보안: 솔버와 supervisor를 다른 Linux 사용자로, 솔버는 비밀 없음·외부 egress 제한, 솔버 cwd는
  깨끗한 작업 디렉터리(.claude/.mcp.json 없음).
- Windows 작업 스케줄러 heartbeat watchdog, 재부팅 복구, 덮개 닫힘 3시간 실측.
- 72시간 시험 가동 → 무인 24h.

---

## CLAUDE.md 연습 레인 문단 (제안 — 사용자가 검토 후 반영)
현재 CLAUDE.md는 "풀이 = 사람이 연 세션의 ctf-solve"만 정의한다. 무인 연습 레인을 허용하려면
아래 문단을 `## Modes` 위에 추가한다. (에이전트가 자기 운영 규칙을 스스로 넓히지 않도록, 이 반영은
사용자가 직접 한다.)

```markdown
## Practice lane — unattended growth on the LG gram (user opted in, 2026-11-29)

When the user enables the `ops/` practice queue, unattended practice solving is
allowed and is **not ad-hoc**: a Python supervisor launches one `claude -p` solver per
challenge (never `--bare`); collection, triage, reproduce, verify and gating stay in the
framework modules, and every experiment still runs through the category sandbox harness
with the same budget / evidence / checkpoint / writeup rules. Freeform "풀어줘" and real
contests keep defaulting to the `ctf-solve` skill.

- **Billing:** Claude Max subscription only. No `ANTHROPIC_API_KEY` in the worker env, no
  extra-usage. Stop everything and alert on any account / billing / auth error event.
- **Usage gate:** start a new challenge only if 5-hour usage + expected per-challenge cost
  ≤ 70% (and weekly ≤ 70%). No/stale signal → wait (fail-closed). Default concurrency 1.
- **Sources:** practice/wargame sites (Dreamhack first, plus pwn.college, picoCTF,
  CryptoHack, Root-Me, OverTheWire, PortSwigger Academy, public CTF archives) are
  collected automatically at a low request rate, using a session the user logged in by
  hand. Never solve CAPTCHAs or bypass login walls — skip that source and alert.
  Benchmarks (NYU CTF Bench test, Cybench) are weekly evaluation only and never enter
  the experience store.
- **Submission:** a verified flag may be submitted once to the wargame site it came from.
  The practice lane never submits to a contest server.
- **Growth:** experience cards live outside `skills/` (store/practice/), verified-only
  injection; self-modification stays off for the first ~4 weeks (baseline first); tool /
  harness changes go to a weekly report for the user's approval.
- **Cyber refusals:** a `[cyber]` refusal ends that challenge (no rephrasing / retry);
  two distinct challenges refused in one category within 24h pause that category until
  the user re-enables it.
```

## Starting / stopping the lane (after images are built)

```
# one-time: seed + install + start the systemd service + logon keepalive
wsl -u root -- bash ~/ctf_agent_v3/ops/gram/04_enable_service.sh inwoo

# check it
wsl -u root -- systemctl status ctf-practice
wsl -- bash -lc "cd ~/ctf_agent_v3 && python3 -m ops.run_practice --status"

# stop / start
wsl -u root -- systemctl stop ctf-practice
wsl -u root -- systemctl start ctf-practice
```

The loop caps usage at ~62% (5h and weekly) while unattended, growth stays OFF,
concurrency 1, solver runs with --strict-mcp-config (no host connectors). Alerts
go to store/practice/alerts.log until a Discord webhook is set in config/practice.env.
Problem source is offline seeded challenges until the site collectors are added
(those need a hand-logged-in session).
