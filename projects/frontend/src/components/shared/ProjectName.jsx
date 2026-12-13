import { useUser } from '@/contexts/UserContext';

/**
 * A project's name, for a row that carries its id (an agent run or batch): the name among the user's projects, the
 * id itself for one they can no longer reach, NONE for no project.
 * @param {{ id: string | null | undefined, none?: string }} props
 */
const ProjectName = ({ id, none = 'none' }) => {
  const { projects } = useUser();
  if (!id) return <>{none}</>;
  return <bdi>{projects.find((p) => p.id === id)?.name ?? id}</bdi>;
};

export default ProjectName;
