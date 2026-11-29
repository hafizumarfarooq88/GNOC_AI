import { FileWarning } from "lucide-react";
import { PageContainer } from "@/components/layout/PageContainer";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader } from "@/components/ui/card";

export function ErrorPage({
  title = "Page not found",
  description = "The requested portal path does not exist or could not be rendered.",
  onGoHome,
}: {
  title?: string;
  description?: string;
  onGoHome: () => void;
}) {
  return (
    <PageContainer>
      <Card className="mx-auto w-full max-w-xl">
        <CardHeader>
          <div className="flex items-center gap-2.5">
            <FileWarning className="h-5 w-5 text-destructive" aria-hidden="true" />
            <h1 className="text-xl font-semibold leading-none tracking-tight">{title}</h1>
          </div>
          <CardDescription>{description}</CardDescription>
        </CardHeader>
        <CardContent>
          <Button onClick={onGoHome}>Return home</Button>
        </CardContent>
      </Card>
    </PageContainer>
  );
}
