#!/usr/bin/env python3
"""asynciomove.py - does an asyncio loop started on the target survive the recall? (0090)

    python3 asynciomove.py [countdown seconds, default 30]    migrate at the first countdown, recall at the second

call_soon_threadsafe() wakes a sleeping loop through a socketpair the loop creates for itself. A migrated run of
0089 loses that pair at the recall: step 2 then only wakes when a timer fires.
"""
import asyncio
import sys
import threading
import time

COUNTDOWN = int(sys.argv[1]) if len(sys.argv) > 1 else 30
fails = 0


def verdict(step, ok):
    global fails
    print("%s  %s" % ("PASS" if ok else "FAIL", step), flush=True)
    fails += not ok


def countdown(what):
    print("asynciomove: %s (%d s)" % (what, COUNTDOWN), flush=True)


async def woken_from_a_thread(loop):
    """True if a thread can wake the sleeping loop at once (not only when the 10 s timeout fires)."""
    done = loop.create_future()
    timer = threading.Timer(0.5, loop.call_soon_threadsafe, args=(done.set_result, None))
    start = time.monotonic()
    timer.start()
    await asyncio.wait([done], timeout=10)
    return done.done() and time.monotonic() - start < 3


async def main():
    loop = asyncio.get_running_loop()
    verdict("1 away: a thread wakes the loop", await woken_from_a_thread(loop))
    countdown("RECALL ME NOW")
    await asyncio.sleep(COUNTDOWN)
    ok = True
    for _ in range(3):
        ok = ok and await woken_from_a_thread(loop)
    verdict("2 a thread still wakes the loop (3 times)", ok)


countdown("MIGRATE ME NOW")
time.sleep(COUNTDOWN)
asyncio.run(main())
print("asynciomove: %d FAIL(s)" % fails)
sys.exit(fails != 0)
