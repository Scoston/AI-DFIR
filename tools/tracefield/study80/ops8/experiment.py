# SPDX-License-Identifier: Apache-2.0
"""Paired deterministic stress experiment; no actual requests or downtime."""
import json
from archive import SLOT, OFFSET, choose


def trial(coupling):
    total=30*96
    main=combined=primary=equivalent=context=0
    for i in range(total):
        t=OFFSET+(1_000_000+i)*SLOT
        # Fixed 2-hour and 30-minute interruptions in each synthetic day.
        good=i%96 >= 8
        alternate=good if coupling else (i%96 not in (6,7))
        main+=good
        combined+=good or alternate
        # Fixed 3-hour and 1-hour provider disruptions.
        available=i%96 >= 12
        other=available if coupling else i%96 not in (10,11,12,13)
        state={'last':t,'heartbeat':'current'}
        def source(name,kind,ok):
            return name,kind,state,dict(state='ok' if ok else 'failed',ok=t if ok else t-SLOT,
                                        due=t+SLOT, usable=ok,reason='' if ok else 'HTTP 403')
        first=source('main','filing',available)
        primary+=choose([first],'filing',t) is not None
        equivalent+=choose([first,source('alternate','filing',other)],'filing',t) is not None
        context+=choose([first,source('context','price',True)],'filing',t) is not None
    return dict(windows=total,RQ14=dict(primary=main,paired=combined),
                RQ15=dict(primary=primary,pairedEquivalent=equivalent,pairedPrice= context))


if __name__ == '__main__':
    result={'design':'Synthetic 15-minute windows; deterministic paired outage stress test',
            'partiallyOverlapping':trial(False),'sharedOutage':trial(True)}
    assert result['partiallyOverlapping']['RQ14']=={'primary':2640,'paired':2820}
    assert result['partiallyOverlapping']['RQ15']=={'primary':2520,'pairedEquivalent':2820,'pairedPrice':2520}
    assert result['sharedOutage']['RQ14']['paired']==2640 and result['sharedOutage']['RQ15']['pairedEquivalent']==2520
    print(json.dumps(result,indent=2))
