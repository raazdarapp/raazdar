import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { argon2idAsync } from "@noble/hashes/argon2.js";
self.PQ2 = { kem1024: ml_kem1024, argon2id: argon2idAsync };
