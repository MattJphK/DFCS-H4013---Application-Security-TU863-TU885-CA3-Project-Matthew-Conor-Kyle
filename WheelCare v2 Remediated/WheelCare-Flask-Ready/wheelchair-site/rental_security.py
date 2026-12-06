from datetime import date, timedelta

MAX_DAYS = 90
MAX_ADVANCE_DAYS = 365

OUTSTANDING = ('Pending', 'Approved', 'Active')
RESERVED = ('Approved', 'Active')
TRANSITIONS = {'Pending': {'Approved','Rejected','Cancelled'}, 'Approved': {'Active','Cancelled'}, 'Active': {'Completed','Cancelled'}}

def dates(start, end):
    try:
        a, b = date.fromisoformat(start), date.fromisoformat(end)
        if a.isoformat() != start or b.isoformat() != end or b < a:
            raise ValueError
    except (ValueError, TypeError):
        raise ValueError('Invalid rental dates.') from None
    return a,b

def peak(conn, chair, start=None, end=None, exclude=None):
    rows = conn.execute("SELECT start_date,end_date FROM rentals WHERE wheelchair_id=? AND status IN ('Approved','Active') AND rental_id != ?", (chair, exclude or -1))
    events = []
    for row in rows:
        a,b = dates(row['start_date'],row['end_date'])
        if start is not None: a,b=max(a,start),min(b,end)
        if a <= b:
            events.extend([(a.toordinal(),1),(b.toordinal()+1,-1)])
    count=maximum=0
    for _,delta in sorted(events):
        count += delta
        maximum=max(maximum,count)
    return maximum

def check_booking(conn, patient, chair, start, end, exclude=None, new=False):
    a,b=dates(start,end)
    if (b - a).days > MAX_DAYS: raise ValueError(f'A rental can be at most {MAX_DAYS} days long.')
    if a > date.today() + timedelta(days=MAX_ADVANCE_DAYS): raise ValueError('A rental cannot start more than a year ahead.')
    if new and a < date.today(): raise ValueError('Start date cannot be in the past.')
    stock=conn.execute('SELECT quantity FROM wheelchairs WHERE wheelchair_id=?',(chair,)).fetchone()
    if not stock or peak(conn,chair,a,b,exclude)>=stock['quantity']:
        raise ValueError('No wheelchair available for these dates.')
    if conn.execute("SELECT 1 FROM rentals WHERE patient_id=? AND rental_id != ? AND status IN ('Pending','Approved','Active') AND start_date<=? AND end_date>=?",(patient,exclude or -1,end,start)).fetchone():
        raise ValueError('You already have an overlapping rental.')
    if new and conn.execute("SELECT COUNT(*) FROM rentals WHERE patient_id=? AND status IN ('Pending','Approved','Active')",(patient,)).fetchone()[0]>=3:
        raise ValueError('Maximum three outstanding rentals per patient.')

def update_rental(conn, rental_id, status, start, end, role, actor):
    r=conn.execute('SELECT * FROM rentals WHERE rental_id=?',(rental_id,)).fetchone()
    if not r: raise ValueError('Rental not found.')
    if not isinstance(status,str): raise ValueError('Invalid rental status.')
    old=r['status']; start=r['start_date'] if start is None else start; end=r['end_date'] if end is None else end
    a,b=dates(start,end)
    changed=(start,end)!=(r['start_date'],r['end_date'])
    if old not in TRANSITIONS or (status != old and status not in TRANSITIONS[old]):
        raise ValueError('Invalid rental status transition.')
    if status=='Cancelled' and role!='admin': raise ValueError('Only administrators may cancel rentals.')
    if changed and (old=='Active' or a<date.today()): raise ValueError('Cannot backdate or reschedule an active rental.')
    if status in OUTSTANDING:
        if status=='Approved' and old=='Pending' and a<date.today(): raise ValueError('Cannot approve a backdated rental.')
        check_booking(conn,r['patient_id'],r['wheelchair_id'],start,end,rental_id)
    if status=='Active' and old!='Active' and not a<=date.today()<=b: raise ValueError('Activation must occur within rental dates.')
    conn.execute('UPDATE rentals SET start_date=?,end_date=?,status=?,approved_by=? WHERE rental_id=?',(start,end,status,actor if status=='Approved' and old=='Pending' else r['approved_by'],rental_id))
