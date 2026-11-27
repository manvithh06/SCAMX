import { Compass } from 'lucide-react';
import { Link } from 'react-router-dom';
import { Button, EmptyState } from '@/components/ui/Primitives';

export function NotFoundPage() {
  return (
    <EmptyState
      icon={<Compass className="h-6 w-6" />}
      title="Page not found"
      description="That route does not exist in SCAMX."
      action={
        <Link to="/dashboard">
          <Button size="sm">Go to dashboard</Button>
        </Link>
      }
    />
  );
}
