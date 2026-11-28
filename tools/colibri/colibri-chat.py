#!/usr/bin/env python3
#
# MattX - The Modern Single System Image (SSI) Cluster
# 
# Copyright (c) 2026 by Matthias Rechenburg
# All rights reserved.
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
#
# Commercial licensing options are available upon request.
#

"""
colibri_chat.py - tiny chat client for an OpenAI compatible endpoint (colibri) - MattX QA helper

Talks to http://127.0.0.1:8000/v1 by default, streams the answer, keeps the conversation, and prints the time to the
first token and the chunks/s after every answer, so you can compare the engine before, during and after a migration.

    pip install openai
    ./colibri_chat.py                       # interactive chat
    ./colibri_chat.py -p "Say hi"           # one question, then exit
    ./colibri_chat.py --base-url http://10.0.0.11:8000/v1 --max-tokens 64

In the chat:  /reset  forget the conversation    /stats  timing of all answers so far    /quit  (or Ctrl-D) leave
Ctrl-C while an answer is streaming stops that answer only.
"""
import argparse
import sys
import time

try:
    from openai import OpenAI
    import openai
except ImportError:
    sys.exit("The 'openai' module is missing:  pip install openai")


def pick_model(client, wanted):
    """The model the user asked for, else the first one the server lists, else 'colibri'."""
    if wanted:
        return wanted
    try:
        models = [m.id for m in client.models.list().data]
        if models:
            print(f"[model] server offers: {', '.join(models)} -> using '{models[0]}'")
            return models[0]
    except Exception as e:  # engines may not implement /models
        print(f"[model] /models not available ({type(e).__name__}), using 'colibri'")
    return "colibri"


def ask(client, args, model, messages):
    """One request. Returns (answer, ttft, total, chunks) or None when it failed."""
    t0 = time.monotonic()
    ttft = None
    chunks = 0
    parts = []
    kwargs = dict(model=model, messages=messages, temperature=args.temperature)
    if args.max_tokens:
        kwargs["max_tokens"] = args.max_tokens
    try:
        if args.no_stream:
            r = client.chat.completions.create(**kwargs)
            text = r.choices[0].message.content or ""
            ttft = time.monotonic() - t0
            print(text)
            usage = getattr(r, "usage", None)
            chunks = getattr(usage, "completion_tokens", 0) or 0
            parts.append(text)
        else:
            stream = client.chat.completions.create(stream=True, **kwargs)
            try:
                for chunk in stream:
                    if not chunk.choices:
                        continue
                    piece = chunk.choices[0].delta.content
                    if not piece:
                        continue
                    if ttft is None:
                        ttft = time.monotonic() - t0
                    chunks += 1
                    parts.append(piece)
                    print(piece, end="", flush=True)
            except KeyboardInterrupt:
                print("\n[stopped by Ctrl-C]")
            finally:
                try:
                    stream.close()
                except Exception:
                    pass
            print()
    except KeyboardInterrupt:
        print("\n[stopped by Ctrl-C]")
    except openai.APIConnectionError as e:
        print(f"\n[error] cannot reach {args.base_url}: {e}\n        is the colibri server running, is the port right?")
        return None
    except openai.APITimeoutError:
        print(f"\n[error] no answer within {args.timeout:.0f}s (a migrating or very slow engine? raise --timeout)")
        return None
    except openai.APIStatusError as e:
        print(f"\n[error] HTTP {e.status_code}: {e.response.text[:300]}")
        return None
    total = time.monotonic() - t0
    return "".join(parts), ttft, total, chunks


def report(ttft, total, chunks):
    gen = (total - ttft) if ttft is not None else None
    rate = f"{chunks / gen:.2f} chunks/s" if gen and gen > 0.05 and chunks > 1 else "n/a"
    t = f"{ttft:.2f}s" if ttft is not None else "none"
    print(f"[time] first token {t}, total {total:.2f}s, {chunks} chunks, {rate}")


def main():
    ap = argparse.ArgumentParser(description="Tiny chat client for an OpenAI compatible endpoint (colibri)")
    ap.add_argument("--base-url", default="http://127.0.0.1:8000/v1")
    ap.add_argument("--api-key", default="none", help="the server does not check it, the openai module insists on one")
    ap.add_argument("--model", default=None, help="default: first model the server lists, else 'colibri'")
    ap.add_argument("--system", default=None, help="system prompt")
    ap.add_argument("--max-tokens", type=int, default=128, help="0 = server default (default 128: a slow engine stays testable)")
    ap.add_argument("--temperature", type=float, default=0.7)
    ap.add_argument("--timeout", type=float, default=1800.0, help="seconds to wait for an answer (default 1800)")
    ap.add_argument("--no-stream", action="store_true", help="wait for the whole answer instead of streaming it")
    ap.add_argument("-p", "--prompt", default=None, help="ask this one question and exit")
    args = ap.parse_args()

    # max_retries=0: a slow engine must never get the same prompt twice
    client = OpenAI(base_url=args.base_url, api_key=args.api_key, timeout=args.timeout, max_retries=0)
    model = pick_model(client, args.model)
    history = [{"role": "system", "content": args.system}] if args.system else []
    stats = []

    def turn(text):
        history.append({"role": "user", "content": text})
        res = ask(client, args, model, history)
        if res is None:
            history.pop()            # keep the conversation consistent, the question can be sent again
            return False
        answer, ttft, total, chunks = res
        history.append({"role": "assistant", "content": answer})
        stats.append((ttft, total, chunks))
        report(ttft, total, chunks)
        return True

    if args.prompt:
        sys.exit(0 if turn(args.prompt) else 1)

    print(f"colibri chat -> {args.base_url}  model '{model}'   (/reset /stats /quit, Ctrl-C stops an answer)")
    while True:
        try:
            line = input("\nyou> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        if line in ("/quit", "/exit"):
            break
        if line == "/reset":
            history[:] = history[:1] if args.system else []
            print("[conversation cleared]")
            continue
        if line == "/stats":
            for i, (ttft, total, chunks) in enumerate(stats, 1):
                print(f"  #{i}: first token {ttft if ttft is None else round(ttft, 2)}s, total {total:.2f}s, {chunks} chunks")
            if not stats:
                print("  nothing yet")
            continue
        print("colibri> ", end="", flush=True)
        turn(line)


if __name__ == "__main__":
    main()
