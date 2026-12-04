from app import phalanx3, ngen
# F1: apiminer must accept slashless paths (the regression that zeroed a 400KB bundle)
t = 'fetch("api/v2/kyc") x api/v1/ws "/graphql" _next/api/user'
print('slashless paths:', phalanx3.apiminer(t)['paths'])
print('debug both forms:', phalanx3.apiminer('.git/config and /.git/config')['debug_hits'])
# F2: keyscan must still prove a known vector
print('prove:', ngen.scan(b'k=0x'+b'00'*31+b'01')['proved'])
# F3: xray must still separate hot from flat
import os
print('xray hot:', phalanx3.xray(os.urandom(512))['verdict'], '| flat:', phalanx3.xray(b'abc '*300)['verdict'])
