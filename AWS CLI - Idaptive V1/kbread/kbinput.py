# Copyright 2019 CyberArk, LLC.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import sys
import platform
if platform.system() == 'Windows':
    import msvcrt
import logging

shouldExit = False

def readInput(caption, queue):
    sys.stdout.write('%s :' % caption)
    sys.stdout.flush()
    input = ''

    if platform.system() != 'Windows':
        # On macOS / Linux use a simple blocking readline instead of msvcrt
        line = sys.stdin.readline()
        input = line.rstrip('\n')
        queue.put(input)
        return True

    # Windows: non-blocking character-by-character read via msvcrt
    while True:
        if msvcrt.kbhit():
            byte_arr = msvcrt.getche()
            if ord(byte_arr) == 13:   # Enter key
                break
            elif ord(byte_arr) >= 32: # Printable character
                input += "".join(map(chr, byte_arr))
        global shouldExit
        if shouldExit:
            logging.info("User used the URL. No need for password input")
            return False

    queue.put(input)
    return True
