import { useNavigate } from 'react-router-dom';

export const useFileNavigation = () => {
  const navigate = useNavigate();

  return (/** @type {{ object_id: string }} */ finding) => {
    void navigate(`/files/${finding.object_id}`, {
      state: {
        from: 'findings',
      }
    });
  };
};
