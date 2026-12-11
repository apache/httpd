/* Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/* LD_PRELOAD shim for testing mod_md's RSA-to-EC account key fallback
 * (md_acme_acct.c). Makes RSA key generation fail while leaving every
 * other algorithm, including EC, untouched -- simulating a libcrypto
 * build/policy that refuses RSA keygen. */

#include <dlfcn.h>
#include <stdlib.h>
#include <openssl/evp.h>

EVP_PKEY_CTX *EVP_PKEY_CTX_new_id(int id, ENGINE *e)
{
    static EVP_PKEY_CTX *(*real)(int, ENGINE *) = NULL;

    if (!real) {
        real = dlsym(RTLD_NEXT, "EVP_PKEY_CTX_new_id");
        if (!real) abort();
    }
    if (id == EVP_PKEY_RSA) {
        return NULL;
    }
    return real(id, e);
}
