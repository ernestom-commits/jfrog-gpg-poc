
export interface AfterCreateRequest {
    metadata: AfterCreateMetadata | undefined;
    headers: { [key: string]: Header };
    userContext: UserContext | undefined;
    artifactProperties: { [key: string]: ArtifactProperties };
}

export interface AfterCreateResponse {
    message: string;
    executionStatus?: string;
}

export interface AfterCreateMetadata {
    repoPath: RepoPath | undefined;
    contentLength: number;
    lastModified: number;
    servletContextUrl: string;
    repoType: RepoType;
}

export interface RepoPath {
    key: string;
    path: string;
    id: string;
    isRoot: boolean;
    isFolder: boolean;
}

export interface Header {
    value: string[];
}

export interface UserContext {
    id: string;
    isToken: boolean;
    realm: string;
}

export interface ArtifactProperties {
    value: string[];
}

export enum RepoType {
    REPO_TYPE_UNSPECIFIED = 0,
    REPO_TYPE_LOCAL = 1,
    REPO_TYPE_REMOTE = 2,
    REPO_TYPE_FEDERATED = 3,
    UNRECOGNIZED = -1,
}
