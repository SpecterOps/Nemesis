// Shown instead of the application to a user whose password an administrator generated (a new account, a reset):
// the server refuses everything else until they choose their own.
import { ChangePassword } from '@/components/Settings/sections/ProfileSection';
import { useAuth, useCurrentUser } from '@/contexts/AuthContext';
import logoDark from '@/img/nemesis_logo_dark.png';
import logoLight from '@/img/nemesis_logo_light.png';

const ChoosePasswordPage = () => {
  const user = useCurrentUser();
  const { logout, refresh } = useAuth();
  return (
    <div className="min-h-screen flex items-center justify-center bg-gray-100 dark:bg-dark-primary p-4">
      <main className="bg-white dark:bg-dark-secondary rounded-lg p-6 w-96 max-w-full shadow-xl">
        <div className="h-10 flex justify-center mb-4">
          <img src={logoLight} alt="Nemesis" className="h-full w-auto object-contain dark:hidden" />
          <img src={logoDark} alt="Nemesis" className="h-full w-auto object-contain hidden dark:block" />
        </div>
        <h1 className="text-xl font-semibold text-center text-gray-900 dark:text-gray-100 mb-2">Choose your password</h1>
        <p className="text-sm text-gray-600 dark:text-gray-400 mb-4">
          {user.username}, an administrator set the password you signed in with. Choose your own to continue.
        </p>
        <ChangePassword currentLabel="Password you were given" submitLabel="Set password and continue" onChanged={refresh} />
        <button
          type="button"
          onClick={() => void logout()}
          className="mt-4 text-sm text-gray-600 dark:text-gray-400 hover:underline"
        >
          Sign out
        </button>
      </main>
    </div>
  );
};

export default ChoosePasswordPage;
