// The projects a service account reaches, which its tokens can be limited to. There is no API listing one account's
// projects, so they come from the members of each project the signed-in user can see.

const ACCESS_ALL = 'projects:AccessAll';

/**
 * @template {{ name: string }} P
 * @param {{ id: string, permissions: string[] }} account
 * @param {P[]} projects the projects the signed-in user reaches
 * @param {(project: string) => Promise<{ id: string }[]>} listMembers
 * @returns {Promise<P[]>}
 */
export async function accountProjects(account, projects, listMembers) {
  // Its role reaches every project. Creating its token needs every permission it has, so the signed-in user then
  // reaches every project too.
  if (account.permissions.includes(ACCESS_ALL)) return projects;
  const members = await Promise.all(projects.map((p) => listMembers(p.name)));
  return projects.filter((_, i) => members[i].some((m) => m.id === account.id));
}
