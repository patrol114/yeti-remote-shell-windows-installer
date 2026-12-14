# Third-party notices

## Go runtime and standard library

The Windows executable is built with Go and includes Go runtime and standard-library code. Copyright 2009 The Go Authors. The Go license requires this notice and its disclaimer to accompany binary distributions:

    Copyright 2009 The Go Authors.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are
    met:

       * Redistributions of source code must retain the above copyright
         notice, this list of conditions and the following disclaimer.
       * Redistributions in binary form must reproduce the above
         copyright notice, this list of conditions and the following disclaimer
         in the documentation and/or other materials provided with the
         distribution.
       * Neither the name of Google LLC nor the names of its
         contributors may be used to endorse or promote products derived from
         this software without specific prior written permission.

    THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
    "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
    LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
    A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
    OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
    SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
    LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
    DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
    THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
    (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
    OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

The authoritative Go license is also available at https://go.dev/LICENSE.

## Build tools

Node.js and GNU Binutils are build-time tools and are not bundled in the installer. Their respective upstream licenses apply to those tools. The Windows APIs called by the installer are provided by Windows and are not redistributed here. The resource file only declares the application manifest and version information.

## Downloaded runtime components

The installer does not bundle the separately distributed Yeti Remote Shell Agent or Node.js runtime. It retrieves the requested Agent from remote.yetiai.pl after verifying the signed release manifest and archive hash, and, on the standard GUI path with no explicit NODE_BIN override or compatible existing runtime, retrieves the pinned Node.js runtime from nodejs.org after hash verification. Invalid explicit overrides or existing invalid managed runtimes fail closed. Those separately downloaded components retain their own licenses and terms; this repository's MIT license does not apply to them.
