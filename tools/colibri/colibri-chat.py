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
    ./colibri_chat.py --random              # keep the engine busy with random small talk (soak / ping-pong test)
    ./colibri_chat.py --random --pause 0.5,4 --count 200 --log chat.jsonl

--random: after every answer the client waits a random time (--pause MIN,MAX seconds) and sends the next random
short sentence, forever (or --count N turns). Only the last --keep exchanges stay in the context, so a small model
(bonsai-9b) never sees a big prompt. A failed or timed-out request (the engine is migrating?) is logged and the
loop goes on; --max-errors failures in a row end it. Ctrl-C ends it with a timing summary. --log writes one JSON
line per turn (wall clock time, prompt, first token, total, chunks) to line up slow turns with the migration log.

In the chat:  /reset  forget the conversation    /stats  timing of all answers so far    /quit  (or Ctrl-D) leave
Ctrl-C while an answer is streaming stops that answer only.
"""
import argparse
import json
import random
import statistics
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
                args.interrupted = True
                print("\n[stopped by Ctrl-C]")
            finally:
                try:
                    stream.close()
                except Exception:
                    pass
            print()
    except KeyboardInterrupt:
        args.interrupted = True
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


# ---------------------------------------------------------------------------------------------------------------------
# --random: short small talk for a small model. Fixed lines + templates filled from word lists: a few thousand
# different sentences, all under ~12 words, nothing that needs knowledge, long answers or a big context.
# ---------------------------------------------------------------------------------------------------------------------
RANDOM_SYSTEM = "You are a friendly chat partner. Answer in one or two short sentences."

SMALL_TALK = [
    "Hi there!", "Good morning!", "How is your day going?", "What's up?", "Tell me something nice.",
    "Say hello in three languages.", "What is your favorite color?", "Do you prefer tea or coffee?",
    "Tell me a very short joke.", "Give me a fun fact.", "What is a good name for a cat?",
    "Describe the sea in one sentence.", "What makes people happy?", "Is it better to be early or late?",
    "Name three fruits.", "Name two animals that can swim.", "Tell me a one-line riddle.",
    "What do you do when it rains?", "Which season do you like best?", "Give me a tip for a good day.",
    "What is the opposite of cold?", "Can you count from one to five?", "Say something about the moon.",
    "What is your favorite number?", "Do you like music?", "Name a color of the rainbow.",
    "What should I have for lunch?", "Tell me a short story about a robot.", "What sound does a cow make?",
    "Is a tomato a fruit or a vegetable?", "Wish me a nice weekend.", "What is a good hobby?",
    "How do you say thank you in French?", "What is the capital of Italy?", "Finish this: roses are red.",
    "What is two plus two?", "Which is bigger, a mouse or an elephant?", "Give me a word that rhymes with cat.",
    "Is the sun a star?", "Tell me something about bees.", "What is a good movie night snack?",
    "Do you like mountains or beaches?", "What color is the sky at noon?", "Suggest a name for a boat.",
]
FOLLOW_UPS = [
    "Really?", "Why is that?", "Nice, tell me more.", "Can you say that shorter?", "Interesting!",
    "Can you give an example?", "Hmm, okay.", "And what else?", "Thanks!", "Cool.", "Say that again, please.",
    "Why do you think so?", "I see. Anything else?", "Ha, good one.",
]
THINGS = ["pizza", "rain", "chess", "bicycles", "winter", "dogs", "coffee", "the ocean", "trains", "stars", "bread",
          "snow", "books", "jazz", "gardens", "clouds", "robots", "cheese", "football", "pasta", "tea", "mountains",
          "birds", "cake", "rivers", "lamps", "sunsets", "bananas", "forests", "kites"]
TEMPLATES = [
    "What do you think about {a}?", "Tell me a short joke about {a}.", "Describe {a} in one sentence.",
    "Do you like {a} or {b}?", "Why do people like {a}?", "Give me one fun fact about {a}.",
    "Write one line about {a}.", "What goes well with {a}?", "Is {a} better than {b}?",
    "Can you rhyme something with {a}?", "Name one thing {a} and {b} have in common.",
    "What would you say to someone who loves {a}?", "Say something friendly about {a}.",
]


def random_sentence(rng, after_answer):
    """One short random line. After an answer there is a chance (20%) of a natural follow-up like 'Really?'."""
    if after_answer and rng.random() < 0.2:
        return rng.choice(FOLLOW_UPS)
    if rng.random() < 0.4:
        return rng.choice(SMALL_TALK)
    a, b = rng.sample(THINGS, 2)
    return rng.choice(TEMPLATES).format(a=a, b=b)


def parse_pause(text):
    try:
        lo, _, hi = text.partition(",")
        lo = float(lo)
        hi = float(hi) if hi else lo
    except ValueError:
        sys.exit(f"--pause wants MIN,MAX seconds (e.g. 1,8), got '{text}'")
    if lo < 0 or hi < lo:
        sys.exit("--pause: need 0 <= MIN <= MAX")
    return lo, hi


def sleep_interruptible(seconds, args):
    end = time.monotonic() + seconds
    try:
        while time.monotonic() < end:
            time.sleep(min(0.25, max(0.0, end - time.monotonic())))
    except KeyboardInterrupt:
        args.interrupted = True


def run_random(args, history, stats, turn):
    """The 'keep the LLM busy' loop. Returns the exit code."""
    rng = random.Random(args.seed)
    lo, hi = parse_pause(args.pause)
    keep_head = 1 if args.system else 0
    log = open(args.log, "a", buffering=1) if args.log else None
    turns = errors = consecutive = 0
    after_answer = False
    slow = []   # (total, n, clock)
    print(f"[random] {'forever' if not args.count else str(args.count) + ' turns'}, pause {lo:g}-{hi:g}s, "
          f"context = last {args.keep} exchanges, seed {args.seed if args.seed is not None else 'none'}; Ctrl-C ends it")
    try:
        while not args.interrupted and (not args.count or turns + errors < args.count):
            text = random_sentence(rng, after_answer)
            n = turns + errors + 1
            clock = time.strftime("%H:%M:%S")
            print(f"\n[{clock} #{n}] you> {text}\ncolibri> ", end="", flush=True)
            ok = turn(text)
            rec = {"n": n, "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "prompt": text, "ok": bool(ok)}
            if ok and not args.interrupted:
                ttft, total, chunks = stats[-1]
                turns += 1
                consecutive = 0
                after_answer = True
                rec.update(ttft=None if ttft is None else round(ttft, 3), total=round(total, 3), chunks=chunks)
                slow.append((total, n, clock))
            elif not ok:
                errors += 1
                consecutive += 1
                after_answer = False
                print(f"[random] turn #{n} failed ({consecutive} in a row)")
                if args.max_errors and consecutive >= args.max_errors:
                    print(f"[random] {consecutive} failures in a row: giving up")
                    if log:
                        log.write(json.dumps(rec) + "\n")
                    break
            if log:
                log.write(json.dumps(rec) + "\n")
            # a small model gets a short context: system prompt + the last --keep exchanges
            extra = len(history) - keep_head
            if extra > 2 * args.keep:
                del history[keep_head:len(history) - 2 * args.keep]
            if args.interrupted:
                break
            sleep_interruptible(rng.uniform(lo, hi), args)
    finally:
        if log:
            log.close()
    print(f"\n[random] done: {turns} answers, {errors} failures")
    if stats:
        totals = [t for _, t, _ in stats]
        ttfts = [t for t, _, _ in stats if t is not None]
        if ttfts:
            print(f"[random] first token: min {min(ttfts):.2f}s  median {statistics.median(ttfts):.2f}s  max {max(ttfts):.2f}s")
        print(f"[random] total time:  min {min(totals):.2f}s  median {statistics.median(totals):.2f}s  max {max(totals):.2f}s")
        for total, n, clock in sorted(slow, reverse=True)[:5]:
            print(f"[random]   slowest: #{n} at {clock}: {total:.2f}s")
    return 1 if (args.max_errors and consecutive >= args.max_errors) else 0


def main():
    ap = argparse.ArgumentParser(description="Tiny chat client for an OpenAI compatible endpoint (colibri)")
    ap.add_argument("--base-url", default="http://127.0.0.1:8000/v1")
    ap.add_argument("--api-key", default="none", help="the server does not check it, the openai module insists on one")
    ap.add_argument("--model", default=None, help="default: first model the server lists, else 'colibri'")
    ap.add_argument("--system", default=None, help="system prompt")
    ap.add_argument("--max-tokens", type=int, default=None,
                    help="0 = server default (default 128, 64 with --random: a slow engine stays testable)")
    ap.add_argument("--temperature", type=float, default=0.7)
    ap.add_argument("--timeout", type=float, default=1800.0, help="seconds to wait for an answer (default 1800)")
    ap.add_argument("--no-stream", action="store_true", help="wait for the whole answer instead of streaming it")
    ap.add_argument("-p", "--prompt", default=None, help="ask this one question and exit")
    ap.add_argument("--random", action="store_true", help="keep the engine busy: random small talk, pause, repeat (Ctrl-C ends)")
    ap.add_argument("--pause", default="1,8", help="--random: random pause between turns, MIN,MAX seconds (default 1,8)")
    ap.add_argument("--count", type=int, default=0, help="--random: stop after N turns (default 0 = until Ctrl-C)")
    ap.add_argument("--keep", type=int, default=3, help="--random: exchanges kept in the context (default 3)")
    ap.add_argument("--seed", type=int, default=None, help="--random: seed, the same seed gives the same sentences")
    ap.add_argument("--log", default=None, help="--random: append one JSON line per turn to this file")
    ap.add_argument("--max-errors", type=int, default=10,
                    help="--random: stop after N failed requests in a row (default 10, 0 = never)")
    args = ap.parse_args()
    args.interrupted = False
    if args.max_tokens is None:
        args.max_tokens = 64 if args.random else 128
    if args.random:
        if args.prompt:
            sys.exit("--random and -p do not go together")
        args.system = args.system or RANDOM_SYSTEM
        if args.keep < 1:
            sys.exit("--keep must be at least 1")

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

    if args.random:
        sys.exit(run_random(args, history, stats, turn))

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
