def unpack_one(tf, member, dest):
    if member.issym() or member.islnk():
        raise ValueError('link rejected')
    tf.extract(member, path=dest)
