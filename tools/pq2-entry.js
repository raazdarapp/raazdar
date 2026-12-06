import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { argon2idAsync } from "@noble/hashes/argon2.js";
self.PQ2 = { kem1024: ml_kem1024, dsa87: ml_dsa87, argon2id: argon2idAsync };
