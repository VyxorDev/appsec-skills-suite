async function q(prisma, id) {
  return prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`;
}
