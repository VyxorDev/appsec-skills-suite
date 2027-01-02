async function q(prisma, sql) {
  return prisma.$queryRawUnsafe(sql);
}
