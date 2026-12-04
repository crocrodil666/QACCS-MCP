P=2**127-1; secret=0x0123456789ABCDEF0123456789ABCDEF
co=[secret,0x1111,0x2222]
sh=[(x,sum(c*(x**i) for i,c in enumerate(co))%P) for x in range(1,6)]
def reb(sub):
    tot=0
    for i,(xi,yi) in enumerate(sub):
        num=den=1
        for j,(xj,_) in enumerate(sub):
            if i!=j: num=num*(-xj)%P; den=den*(xi-xj)%P
        tot=(tot+yi*num*pow(den,P-2,P))%P
    return tot
print(reb(sh[:3]), secret, reb(sh[:3])==secret)
