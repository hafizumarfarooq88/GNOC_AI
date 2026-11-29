import { useAuth } from "@/auth/AuthProvider";
import { PageContainer } from "@/components/layout/PageContainer";
import { ForbiddenState } from "@/components/StateViews";

export function ForbiddenPage({ onGoHome }: { onGoHome?: () => void }) {
  const { me, signOut } = useAuth();
  return (
    <PageContainer>
      <ForbiddenState
        username={me?.username}
        roles={me?.roles ?? []}
        onGoHome={onGoHome}
        onSignOut={() => void signOut()}
      />
    </PageContainer>
  );
}
