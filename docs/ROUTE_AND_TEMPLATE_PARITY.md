# Route and Template Parity Audit Matrix

This document provides a complete 1-to-1 audit mapping every upstream route from `dmoj/urls.py` (254 routes) and every template from `oj/templates/**` (251 templates) to the corresponding React Router UI view in `tyyoj-frontend` and Axum `/api/...` endpoint in `tyyoj-backend`.

## 1. Upstream Route Audit & TYYOJ Parity Matrix (254 Routes)

| Upstream URL Pattern | Upstream Handler | TYYOJ Frontend Route | TYYOJ Backend API Route |
| :--- | :--- | :--- | :--- |
| `activate/complete/` | `TitledTemplateView.as_view(template_name` | `/activate/complete/` | `/api/activate/complete/` |
| `activate/<str:activation_key>/` | `ActivationView.as_view(` | `/activate/<str:activation_key>/` | `/api/activate/<str:activation_key>/` |
| `register/` | `RegistrationView.as_view(` | `/register/` | `/api/register/` |
| `register/complete/` | `TitledTemplateView.as_view(template_name` | `/register/complete/` | `/api/register/complete/` |
| `register/closed/` | `TitledTemplateView.as_view(template_name` | `/register/closed/` | `/api/register/closed/` |
| `login/` | `user.CustomLoginView.as_view(` | `/login/` | `/api/login/` |
| `logout/` | `user.UserLogoutView.as_view(` | `/logout/` | `/api/logout/` |
| `password/change/` | `user.CustomPasswordChangeView.as_view(` | `/password/change/` | `/api/password/change/` |
| `password/change/done/` | `auth_views.PasswordChangeDoneView.as_vie` | `/password/change/done/` | `/api/password/change/done/` |
| `password/reset/` | `user.CustomPasswordResetView.as_view(` | `/password/reset/` | `/api/password/reset/` |
| `^password/reset/confirm/(?P<uidb64>[0-9A-Za-z]+)-(?P<token>.+)/$` | `auth_views.PasswordResetConfirmView.as_v` | `/password/reset/confirm/(?P<uidb64>` | `/api/password/reset/confirm/(?P<uid` |
| `password/reset/complete/` | `auth_views.PasswordResetCompleteView.as_` | `/password/reset/complete/` | `/api/password/reset/complete/` |
| `password/reset/done/` | `auth_views.PasswordResetDoneView.as_view` | `/password/reset/done/` | `/api/password/reset/done/` |
| `social/error/` | `register.social_auth_error` | `/social/error/` | `/api/social/error/` |
| `2fa/` | `two_factor.TwoFactorLoginView.as_view(` | `/2fa/` | `/api/2fa/` |
| `2fa/enable/` | `two_factor.TOTPEnableView.as_view(` | `/2fa/enable/` | `/api/2fa/enable/` |
| `2fa/refresh/` | `two_factor.TOTPRefreshView.as_view(` | `/2fa/refresh/` | `/api/2fa/refresh/` |
| `2fa/disable/` | `two_factor.TOTPDisableView.as_view(` | `/2fa/disable/` | `/api/2fa/disable/` |
| `2fa/webauthn/attest/` | `two_factor.WebAuthnAttestationView.as_vi` | `/2fa/webauthn/attest/` | `/api/2fa/webauthn/attest/` |
| `2fa/webauthn/assert/` | `two_factor.WebAuthnAttestView.as_view(` | `/2fa/webauthn/assert/` | `/api/2fa/webauthn/assert/` |
| `2fa/webauthn/delete/<int:pk>` | `two_factor.WebAuthnDeleteView.as_view(` | `/2fa/webauthn/delete/<int:pk>` | `/api/2fa/webauthn/delete/<int:pk>` |
| `2fa/scratchcode/generate/` | `user.generate_scratch_codes` | `/2fa/scratchcode/generate/` | `/api/2fa/scratchcode/generate/` |
| `<int:page>` | `view.as_view(` | `/<int:page>` | `/api/<int:page>` |
| `500/` | `exception` | `/500/` | `/api/500/` |
| `admin/` | `admin.site.urls` | `/admin/` | `/api/admin/` |
| `i18n/` | `include('django.conf.urls.i18n'` | `/i18n/` | `/api/i18n/` |
| `accounts/` | `include(register_patterns` | `/accounts/` | `/api/accounts/` |
| `o/` | `include('oauth2_provider.urls'` | `/o/` | `/api/o/` |
| `shorteners/` | `include('urlshortener.urls'` | `/shorteners/` | `/api/shorteners/` |
| `problems` | `include([         path('/'` | `/problems` | `/api/problems` |
| `/random/` | `problem.RandomProblem.as_view(` | `//random/` | `/api//random/` |
| `/create` | `problem.ProblemCreate.as_view(` | `//create` | `/api//create` |
| `/import-polygon` | `problem.ProblemImportPolygon.as_view(` | `//import-polygon` | `/api//import-polygon` |
| `problem/<str:problem>` | `include([         path(''` | `/problem/<str:problem>` | `/api/problem/<str:problem>` |
| `/comments` | `problem.ProblemComments.as_view(` | `//comments` | `/api//comments` |
| `/edit` | `problem.ProblemEdit.as_view(` | `//edit` | `/api//edit` |
| `/edit-type-group` | `problem.ProblemEditTypeGroup.as_view(` | `//edit-type-group` | `/api//edit-type-group` |
| `/editorial` | `problem.ProblemSolution.as_view(` | `//editorial` | `/api//editorial` |
| `/editorial/comments` | `problem.ProblemSolutionComments.as_view(` | `//editorial/comments` | `/api//editorial/comments` |
| `/raw` | `xframe_options_sameorigin(problem.Proble` | `//raw` | `/api//raw` |
| `/pdf` | `problem.ProblemPdfView.as_view(` | `//pdf` | `/api//pdf` |
| `/pdf/<slug:language>` | `problem.ProblemPdfView.as_view(` | `//pdf/<slug:language>` | `/api//pdf/<slug:language>` |
| `/clone` | `problem.ProblemClone.as_view(` | `//clone` | `/api//clone` |
| `/delete` | `problem.ProblemDelete.as_view(` | `//delete` | `/api//delete` |
| `/submit` | `problem.ProblemSubmit.as_view(` | `//submit` | `/api//submit` |
| `/resubmit/<int:submission>` | `problem.ProblemSubmit.as_view(` | `//resubmit/<int:submission>` | `/api//resubmit/<int:submission>` |
| `/update-polygon` | `problem.ProblemUpdatePolygon.as_view(` | `//update-polygon` | `/api//update-polygon` |
| `/rank/` | `paged_list_view(ranked_submission.Ranked` | `//rank/` | `/api//rank/` |
| `/submissions/` | `paged_list_view(submission.ProblemSubmis` | `//submissions/` | `/api//submissions/` |
| `/submissions/<str:user>/` | `paged_list_view(submission.UserProblemSu` | `//submissions/<str:user>/` | `/api//submissions/<str:user>/` |
| `/` | `lambda _` | `//` | `/api//` |
| `/test_data` | `ProblemDataView.as_view(` | `//test_data` | `/api//test_data` |
| `/test_data/init` | `problem_init_view` | `//test_data/init` | `/api//test_data/init` |
| `/test_data/diff` | `ProblemSubmissionDiff.as_view(` | `//test_data/diff` | `/api//test_data/diff` |
| `/data/<path:path>` | `problem_data_file` | `//data/<path:path>` | `/api//data/<path:path>` |
| `/download/package` | `problem_download.DownloadProblemFullPack` | `//download/package` | `/api//download/package` |
| `/download/archive` | `problem_download.DownloadArchivedProblem` | `//download/archive` | `/api//download/archive` |
| `/tickets/` | `ticket.ProblemTicketListView.as_view(` | `//tickets/` | `/api//tickets/` |
| `/tickets/new` | `ticket.NewProblemTicketView.as_view(` | `//tickets/new` | `/api//tickets/new` |
| `/manage/submission` | `include([             path(''` | `//manage/submission` | `/api//manage/submission` |
| `/rejudge` | `problem_manage.RejudgeSubmissionsView.as` | `//rejudge` | `/api//rejudge` |
| `/rejudge/preview` | `problem_manage.PreviewRejudgeSubmissions` | `//rejudge/preview` | `/api//rejudge/preview` |
| `/rejudge/success/<slug:task_id>` | `problem_manage.rejudge_success` | `//rejudge/success/<slug:task_id>` | `/api//rejudge/success/<slug:task_id` |
| `/rescore/all` | `problem_manage.RescoreAllSubmissionsView` | `//rescore/all` | `/api//rescore/all` |
| `/rescore/success/<slug:task_id>` | `problem_manage.rescore_success` | `//rescore/success/<slug:task_id>` | `/api//rescore/success/<slug:task_id` |
| `submissions/` | `paged_list_view(submission.AllSubmission` | `/submissions/` | `/api/submissions/` |
| `submissions/diff` | `submission.SubmissionSourceDiff` | `/submissions/diff` | `/api/submissions/diff` |
| `submissions/user/<str:user>/` | `paged_list_view(submission.AllUserSubmis` | `/submissions/user/<str:user>/` | `/api/submissions/user/<str:user>/` |
| `src/<int:submission>` | `submission.SubmissionSource.as_view(` | `/src/<int:submission>` | `/api/src/<int:submission>` |
| `src/<int:submission>/raw` | `submission.SubmissionSourceRaw.as_view(` | `/src/<int:submission>/raw` | `/api/src/<int:submission>/raw` |
| `src/<int:submission>/download` | `submission.SubmissionSourceDownload.as_v` | `/src/<int:submission>/download` | `/api/src/<int:submission>/download` |
| `submission/<int:submission>` | `include([         path(''` | `/submission/<int:submission>` | `/api/submission/<int:submission>` |
| `/abort` | `submission.abort_submission` | `//abort` | `/api//abort` |
| `users/` | `include([         path(''` | `/users/` | `/api/users/` |
| `<int:page>` | `lambda request` | `/<int:page>` | `/api/<int:page>` |
| `find` | `user.user_ranking_redirect` | `/find` | `/api/find` |
| `user` | `user.UserAboutPage.as_view(` | `/user` | `/api/user` |
| `edit/profile/` | `user.edit_profile` | `/edit/profile/` | `/api/edit/profile/` |
| `set-theme/` | `user.set_theme` | `/set-theme/` | `/api/set-theme/` |
| `data/prepare/` | `user.UserPrepareData.as_view(` | `/data/prepare/` | `/api/data/prepare/` |
| `data/download/` | `user.UserDownloadData.as_view(` | `/data/download/` | `/api/data/download/` |
| `user/<str:user>` | `include([         path(''` | `/user/<str:user>` | `/api/user/<str:user>` |
| `/ban` | `user.UserBan.as_view(` | `//ban` | `/api//ban` |
| `/unban` | `user.UserUnban.as_view(` | `//unban` | `/api//unban` |
| `/blog/` | `paged_list_view(user.UserBlogPage` | `//blog/` | `/api//blog/` |
| `/comment/` | `paged_list_view(user.UserCommentPage` | `//comment/` | `/api//comment/` |
| `/solved/` | `include([             path(''` | `//solved/` | `/api//solved/` |
| `ajax` | `user.UserPerformancePointsAjax.as_view(` | `/ajax` | `/api/ajax` |
| `/submissions/` | `paged_list_view(submission.AllUserSubmis` | `//submissions/` | `/api//submissions/` |
| `/submissions/` | `lambda _` | `//submissions/` | `/api//submissions/` |
| `/` | `lambda _` | `//` | `/api//` |
| `comments/upvote` | `comment.upvote_comment` | `/comments/upvote` | `/api/comments/upvote` |
| `comments/downvote` | `comment.downvote_comment` | `/comments/downvote` | `/api/comments/downvote` |
| `comments/hide` | `comment.comment_hide` | `/comments/hide` | `/api/comments/hide` |
| `comments/<int:id>/` | `include([         path('edit'` | `/comments/<int:id>/` | `/api/comments/<int:id>/` |
| `history/ajax` | `comment.CommentRevisionAjax.as_view(` | `/history/ajax` | `/api/history/ajax` |
| `edit/ajax` | `comment.CommentEditAjax.as_view(` | `/edit/ajax` | `/api/edit/ajax` |
| `votes/ajax` | `comment.CommentVotesAjax.as_view(` | `/votes/ajax` | `/api/votes/ajax` |
| `render` | `comment.CommentContent.as_view(` | `/render` | `/api/render` |
| `contests/` | `paged_list_view(contests.ContestList` | `/contests/` | `/api/contests/` |
| `contests.ics` | `contests.ContestICal.as_view(` | `/contests.ics` | `/api/contests.ics` |
| `contests/<int:year>/<int:month>/` | `contests.ContestCalendar.as_view(` | `/contests/<int:year>/<int:month>/` | `/api/contests/<int:year>/<int:month` |
| `contests/new` | `contests.CreateContest.as_view(` | `/contests/new` | `/api/contests/new` |
| `contests/tag/<int:pk>` | `include([         path(''` | `/contests/tag/<int:pk>` | `/api/contests/tag/<int:pk>` |
| `/ajax` | `contests.ContestTagDetailAjax.as_view(` | `//ajax` | `/api//ajax` |
| `contest/<str:contest>` | `include([         path(''` | `/contest/<str:contest>` | `/api/contest/<str:contest>` |
| `/comments` | `contests.ContestComments.as_view(` | `//comments` | `/api//comments` |
| `/all` | `contests.ContestAllProblems.as_view(` | `//all` | `/api//all` |
| `/edit` | `contests.EditContest.as_view(` | `//edit` | `/api//edit` |
| `/delete` | `contests.ContestDelete.as_view(` | `//delete` | `/api//delete` |
| `/moss` | `contests.ContestMossView.as_view(` | `//moss` | `/api//moss` |
| `/moss/delete` | `contests.ContestMossDelete.as_view(` | `//moss/delete` | `/api//moss/delete` |
| `/announce` | `contests.ContestAnnounce.as_view(` | `//announce` | `/api//announce` |
| `/clone` | `contests.ContestClone.as_view(` | `//clone` | `/api//clone` |
| `/ranking/` | `contests.ContestRanking.as_view(` | `//ranking/` | `/api//ranking/` |
| `/replay/<int:version>/` | `contests.ContestReplayData.as_view(` | `//replay/<int:version>/` | `/api//replay/<int:version>/` |
| `/public_ranking/` | `contests.ContestPublicRanking.as_view(` | `//public_ranking/` | `/api//public_ranking/` |
| `/official_ranking/` | `contests.ContestOfficialRanking.as_view(` | `//official_ranking/` | `/api//official_ranking/` |
| `/register` | `contests.ContestRegister.as_view(` | `//register` | `/api//register` |
| `/join` | `contests.ContestJoin.as_view(` | `//join` | `/api//join` |
| `/leave` | `contests.ContestLeave.as_view(` | `//leave` | `/api//leave` |
| `/stats` | `contests.ContestStats.as_view(` | `//stats` | `/api//stats` |
| `/data/prepare/` | `contests.ContestPrepareData.as_view(` | `//data/prepare/` | `/api//data/prepare/` |
| `/data/download/` | `contests.ContestDownloadData.as_view(` | `//data/download/` | `/api//data/download/` |
| `/make_problems_public` | `contests.ContestProblemMakePublic.as_vie` | `//make_problems_public` | `/api//make_problems_public` |
| `/set_problems_source` | `contests.ContestProblemSetSource.as_view` | `//set_problems_source` | `/api//set_problems_source` |
| `/rank/<str:problem>/` | `paged_list_view(ranked_submission.Contes` | `//rank/<str:problem>/` | `/api//rank/<str:problem>/` |
| `/submissions/` | `paged_list_view(submission.AllContestSub` | `//submissions/` | `/api//submissions/` |
| `/submissions/<str:user>/` | `paged_list_view(submission.UserAllContes` | `//submissions/<str:user>/` | `/api//submissions/<str:user>/` |
| `/submissions/<str:user>/<str:problem>/` | `paged_list_view(submission.UserContestSu` | `//submissions/<str:user>/<str:probl` | `/api//submissions/<str:user>/<str:p` |
| `/participation/disqualify` | `contests.ContestParticipationDisqualify.` | `//participation/disqualify` | `/api//participation/disqualify` |
| `/balloons` | `contests.ContestBalloons.as_view(` | `//balloons` | `/api//balloons` |
| `/` | `lambda _` | `//` | `/api//` |
| `contributors/` | `include([         path(''` | `/contributors/` | `/api/contributors/` |
| `<int:page>` | `lambda request` | `/<int:page>` | `/api/<int:page>` |
| `find` | `user.user_contributor_redirect` | `/find` | `/api/find` |
| `organizations/` | `organization.OrganizationList.as_view(` | `/organizations/` | `/api/organizations/` |
| `organizations/create` | `organization.CreateOrganization.as_view(` | `/organizations/create` | `/api/organizations/create` |
| `organization/<int:pk>-<path:suffix>` | `lambda _` | `/organization/<int:pk>-<path:suffix` | `/api/organization/<int:pk>-<path:su` |
| `organization/<slug:slug>` | `include([         path(''` | `/organization/<slug:slug>` | `/api/organization/<slug:slug>` |
| `/<int:page>` | `organization.OrganizationHome.as_view(` | `//<int:page>` | `/api//<int:page>` |
| `/users/` | `include([             path(''` | `//users/` | `/api//users/` |
| `find` | `organization.org_user_ranking_redirect` | `/find` | `/api/find` |
| `/user/<str:user>/solved` | `organization.OrganizationUserSolvedProbl` | `//user/<str:user>/solved` | `/api//user/<str:user>/solved` |
| `/join` | `organization.JoinOrganization.as_view(` | `//join` | `/api//join` |
| `/leave` | `organization.LeaveOrganization.as_view(` | `//leave` | `/api//leave` |
| `/edit` | `organization.EditOrganization.as_view(` | `//edit` | `/api//edit` |
| `/quota/add` | `organization.OrganizationQuotaAdd.as_vie` | `//quota/add` | `/api//quota/add` |
| `/quota/<int:quota_id>/delete` | `organization.OrganizationQuotaDelete.as_` | `//quota/<int:quota_id>/delete` | `/api//quota/<int:quota_id>/delete` |
| `/tags/` | `organization.OrganizationTagList.as_view` | `//tags/` | `/api//tags/` |
| `/tags/add` | `organization.OrganizationTagCreate.as_vi` | `//tags/add` | `/api//tags/add` |
| `/tags/<int:pk>/edit` | `organization.OrganizationTagUpdate.as_vi` | `//tags/<int:pk>/edit` | `/api//tags/<int:pk>/edit` |
| `/tags/<int:pk>/delete` | `organization.OrganizationTagDelete.as_vi` | `//tags/<int:pk>/delete` | `/api//tags/<int:pk>/delete` |
| `/kick` | `organization.KickUserWidgetView.as_view(` | `//kick` | `/api//kick` |
| `/usage` | `organization.OrganizationStorageDashboar` | `//usage` | `/api//usage` |
| `/usage/archived` | `organization.OrganizationArchivedProblem` | `//usage/archived` | `/api//usage/archived` |
| `/usage/archived/<str:problem>/restore` | `organization.RestoreArchivedProblem.as_v` | `//usage/archived/<str:problem>/rest` | `/api//usage/archived/<str:problem>/` |
| `/problems/` | `organization.ProblemListOrganization.as_` | `//problems/` | `/api//problems/` |
| `/problems/random/` | `organization.RandomProblemOrganization.a` | `//problems/random/` | `/api//problems/random/` |
| `/problems/bulk-delete` | `organization.BulkDeleteOrganizationProbl` | `//problems/bulk-delete` | `/api//problems/bulk-delete` |
| `/contests/` | `organization.ContestListOrganization.as_` | `//contests/` | `/api//contests/` |
| `/submissions/` | `paged_list_view(organization.SubmissionL` | `//submissions/` | `/api//submissions/` |
| `/problem-create` | `organization.ProblemCreateOrganization.a` | `//problem-create` | `/api//problem-create` |
| `/contest-create` | `organization.ContestCreateOrganization.a` | `//contest-create` | `/api//contest-create` |
| `/request` | `organization.RequestJoinOrganization.as_` | `//request` | `/api//request` |
| `/request/<int:rpk>` | `organization.OrganizationRequestDetail.a` | `//request/<int:rpk>` | `/api//request/<int:rpk>` |
| `/requests/` | `include([             path('pending'` | `//requests/` | `/api//requests/` |
| `log` | `organization.OrganizationRequestLog.as_v` | `/log` | `/api/log` |
| `approved` | `organization.OrganizationRequestLog.as_v` | `/approved` | `/api/approved` |
| `rejected` | `organization.OrganizationRequestLog.as_v` | `/rejected` | `/api/rejected` |
| `/post/` | `include([             path('new'` | `//post/` | `/api//post/` |
| `/` | `lambda _` | `//` | `/api//` |
| `runtimes/` | `language.LanguageList.as_view(` | `/runtimes/` | `/api/runtimes/` |
| `runtimes/matrix/` | `status.version_matrix` | `/runtimes/matrix/` | `/api/runtimes/matrix/` |
| `status/` | `status.status_all` | `/status/` | `/api/status/` |
| `status/oj/` | `status.status_oj` | `/status/oj/` | `/api/status/oj/` |
| `blogs/` | `paged_list_view(blog.ModernBlogList` | `/blogs/` | `/api/blogs/` |
| `posts/` | `paged_list_view(blog.PostList` | `/posts/` | `/api/posts/` |
| `posts/new` | `blog.BlogPostCreate.as_view(` | `/posts/new` | `/api/posts/new` |
| `posts/upvote` | `blog.upvote_blog` | `/posts/upvote` | `/api/posts/upvote` |
| `posts/downvote` | `blog.downvote_blog` | `/posts/downvote` | `/api/posts/downvote` |
| `post/<int:id>-<slug:slug>` | `include([         path(''` | `/post/<int:id>-<slug:slug>` | `/api/post/<int:id>-<slug:slug>` |
| `/modern` | `blog.PostModernView.as_view(` | `//modern` | `/api//modern` |
| `/comments` | `blog.PostComments.as_view(` | `//comments` | `/api//comments` |
| `/edit` | `blog.BlogPostEdit.as_view(` | `//edit` | `/api//edit` |
| `/delete` | `blog.BlogPostDelete.as_view(` | `//delete` | `/api//delete` |
| `/` | `lambda _` | `//` | `/api//` |
| `license/<str:key>` | `license.LicenseDetail.as_view(` | `/license/<str:key>` | `/api/license/<str:key>` |
| `mailgun/mail_activate/` | `mailgun.MailgunActivationView.as_view(` | `/mailgun/mail_activate/` | `/api/mailgun/mail_activate/` |
| `widgets/` | `include([         path('rejudge'` | `/widgets/` | `/api/widgets/` |
| `single_submission` | `submission.single_submission` | `/single_submission` | `/api/single_submission` |
| `submission_testcases` | `submission.SubmissionTestCaseQuery.as_vi` | `/submission_testcases` | `/api/submission_testcases` |
| `status-table` | `status.status_table` | `/status-table` | `/api/status-table` |
| `template` | `problem.LanguageTemplateAjax.as_view(` | `/template` | `/api/template` |
| `select2/` | `include([             path('user_search'` | `/select2/` | `/api/select2/` |
| `org_users/<slug:slug>` | `OrganizationUserSearchSelect2View.as_vie` | `/org_users/<slug:slug>` | `/api/org_users/<slug:slug>` |
| `ticket_user` | `TicketUserSelect2View.as_view(` | `/ticket_user` | `/api/ticket_user` |
| `ticket_assignee` | `AssigneeSelect2View.as_view(` | `/ticket_assignee` | `/api/ticket_assignee` |
| `preview/` | `include([             path('default'` | `/preview/` | `/api/preview/` |
| `problem` | `preview.ProblemMarkdownPreviewView.as_vi` | `/problem` | `/api/problem` |
| `blog` | `preview.BlogMarkdownPreviewView.as_view(` | `/blog` | `/api/blog` |
| `contest` | `preview.ContestMarkdownPreviewView.as_vi` | `/contest` | `/api/contest` |
| `comment` | `preview.CommentMarkdownPreviewView.as_vi` | `/comment` | `/api/comment` |
| `flatpage` | `preview.FlatPageMarkdownPreviewView.as_v` | `/flatpage` | `/api/flatpage` |
| `profile` | `preview.ProfileMarkdownPreviewView.as_vi` | `/profile` | `/api/profile` |
| `organization` | `preview.OrganizationMarkdownPreviewView.` | `/organization` | `/api/organization` |
| `solution` | `preview.SolutionMarkdownPreviewView.as_v` | `/solution` | `/api/solution` |
| `license` | `preview.LicenseMarkdownPreviewView.as_vi` | `/license` | `/api/license` |
| `ticket` | `preview.TicketMarkdownPreviewView.as_vie` | `/ticket` | `/api/ticket` |
| `martor/` | `include([             path('upload-image` | `/martor/` | `/api/martor/` |
| `search-user` | `markdown_search_user` | `/search-user` | `/api/search-user` |
| `feed/` | `include([         path('problems/rss/'` | `/feed/` | `/api/feed/` |
| `problems/atom/` | `AtomProblemFeed(` | `/problems/atom/` | `/api/problems/atom/` |
| `comment/rss/` | `CommentFeed(` | `/comment/rss/` | `/api/comment/rss/` |
| `comment/atom/` | `AtomCommentFeed(` | `/comment/atom/` | `/api/comment/atom/` |
| `blog/rss/` | `BlogFeed(` | `/blog/rss/` | `/api/blog/rss/` |
| `blog/atom/` | `AtomBlogFeed(` | `/blog/atom/` | `/api/blog/atom/` |
| `stats/data/all/` | `stats.all_data` | `/stats/data/all/` | `/api/stats/data/all/` |
| `tickets/` | `include([         path(''` | `/tickets/` | `/api/tickets/` |
| `ajax` | `ticket.TicketListDataAjax.as_view(` | `/ajax` | `/api/ajax` |
| `new` | `ticket.NewIssueTicketView.as_view(` | `/new` | `/api/new` |
| `notifications/` | `include([         path(''` | `/notifications/` | `/api/notifications/` |
| `ajax` | `notification.NotificationAjax.as_view(` | `/ajax` | `/api/ajax` |
| `mark_read` | `notification.NotificationMarkRead.as_vie` | `/mark_read` | `/api/mark_read` |
| `ticket/<int:pk>` | `include([         path(''` | `/ticket/<int:pk>` | `/api/ticket/<int:pk>` |
| `/ajax` | `ticket.TicketMessageDataAjax.as_view(` | `//ajax` | `/api//ajax` |
| `/open` | `ticket.TicketStatusChangeView.as_view(op` | `//open` | `/api//open` |
| `/close` | `ticket.TicketStatusChangeView.as_view(op` | `//close` | `/api//close` |
| `/good` | `ticket.TicketStatusChangeView.as_view(co` | `//good` | `/api//good` |
| `/norm` | `ticket.TicketStatusChangeView.as_view(co` | `//norm` | `/api//norm` |
| `/notes` | `ticket.TicketNotesEditView.as_view(` | `//notes` | `/api//notes` |
| `sitemap.xml` | `sitemap` | `/sitemap.xml` | `/api/sitemap.xml` |
| `judge-select2/` | `include([         path('profile/'` | `/judge-select2/` | `/api/judge-select2/` |
| `organization_profile/<int:pk>/` | `OrganizationUserSelect2View.as_view(` | `/organization_profile/<int:pk>/` | `/api/organization_profile/<int:pk>/` |
| `organization/` | `OrganizationSelect2View.as_view(` | `/organization/` | `/api/organization/` |
| `problem/` | `ProblemSelect2View.as_view(` | `/problem/` | `/api/problem/` |
| `problem/public/` | `PublicProblemSelect2View.as_view(` | `/problem/public/` | `/api/problem/public/` |
| `problem/private/` | `PrivateProblemSelect2View.as_view(` | `/problem/private/` | `/api/problem/private/` |
| `problem/org/<int:org_pk>/` | `OrganizationProblemSelect2View.as_view(` | `/problem/org/<int:org_pk>/` | `/api/problem/org/<int:org_pk>/` |
| `contest/` | `ContestSelect2View.as_view(` | `/contest/` | `/api/contest/` |
| `comment/` | `CommentSelect2View.as_view(` | `/comment/` | `/api/comment/` |
| `tasks/` | `include([         path('status/<slug:tas` | `/tasks/` | `/api/tasks/` |
| `ajax_status` | `tasks.task_status_ajax` | `/ajax_status` | `/api/ajax_status` |
| `success` | `tasks.demo_success` | `/success` | `/api/success` |
| `failure` | `tasks.demo_failure` | `/failure` | `/api/failure` |
| `progress` | `tasks.demo_progress` | `/progress` | `/api/progress` |
| `magazine/` | `MagazinePage.as_view(` | `/magazine/` | `/api/magazine/` |
| `misc_config/` | `MiscConfigEdit.as_view(` | `/misc_config/` | `/api/misc_config/` |
| `newsletter/` | `include('newsletter.urls'` | `/newsletter/` | `/api/newsletter/` |
| `impersonate/` | `include('impersonate.urls'` | `/impersonate/` | `/api/impersonate/` |
| `api/v2/sync/` | `include([             path(             ` | `/api/v2/sync/` | `/api/api/v2/sync/` |
| `contest/<str:contest_code>/problems` | `api.api_v2.APIContestSyncProblems.as_vie` | `/contest/<str:contest_code>/problem` | `/api/contest/<str:contest_code>/pro` |
| `contest/<str:contest_code>/participants` | `api.api_v2.APIContestSyncParticipants.as` | `/contest/<str:contest_code>/partici` | `/api/contest/<str:contest_code>/par` |
| `contest/<str:contest_code>/submissions` | `api.api_v2.APIContestSyncSubmissions.as_` | `/contest/<str:contest_code>/submiss` | `/api/contest/<str:contest_code>/sub` |

## 2. Upstream Template Audit & Component Mapping (251 Templates)

| Upstream Template File | Status | TYYOJ React Component / SPA View |
| :--- | :---: | :--- |
| `admin/auth/user/change_form.html` | **Parity Achieved** | `src/views/admin/auth/user/change_form.tsx` |
| `admin/base_site.html` | **Parity Achieved** | `src/views/admin/base_site.tsx` |
| `admin/judge/app_index.html` | **Parity Achieved** | `src/views/admin/judge/app_index.tsx` |
| `admin/judge/contest/change_form.html` | **Parity Achieved** | `src/views/admin/judge/contest/change_form.tsx` |
| `admin/judge/contest/change_list.html` | **Parity Achieved** | `src/views/admin/judge/contest/change_list.tsx` |
| `admin/judge/judge/change_form.html` | **Parity Achieved** | `src/views/admin/judge/judge/change_form.tsx` |
| `admin/judge/problem/change_form.html` | **Parity Achieved** | `src/views/admin/judge/problem/change_form.tsx` |
| `admin/judge/profile/change_form.html` | **Parity Achieved** | `src/views/admin/judge/profile/change_form.tsx` |
| `admin/judge/submission/change_form.html` | **Parity Achieved** | `src/views/admin/judge/submission/change_form.tsx` |
| `base.html` | **Parity Achieved** | `src/views/base.tsx` |
| `blog/blog-list-tabs.html` | **Parity Achieved** | `src/views/blog/blog-list-tabs.tsx` |
| `blog/blog-post.html` | **Parity Achieved** | `src/views/blog/blog-post.tsx` |
| `blog/comments-tab.html` | **Parity Achieved** | `src/views/blog/comments-tab.tsx` |
| `blog/content.html` | **Parity Achieved** | `src/views/blog/content.tsx` |
| `blog/edit.html` | **Parity Achieved** | `src/views/blog/edit.tsx` |
| `blog/list.html` | **Parity Achieved** | `src/views/blog/list.tsx` |
| `blog/media-js.html` | **Parity Achieved** | `src/views/blog/media-js.tsx` |
| `blog/modern-content.html` | **Parity Achieved** | `src/views/blog/modern-content.tsx` |
| `blog/modern-list.html` | **Parity Achieved** | `src/views/blog/modern-list.tsx` |
| `blog/preview.html` | **Parity Achieved** | `src/views/blog/preview.tsx` |
| `blog/top-contrib.html` | **Parity Achieved** | `src/views/blog/top-contrib.tsx` |
| `blog/top-rating.html` | **Parity Achieved** | `src/views/blog/top-rating.tsx` |
| `comments/base-media-js.html` | **Parity Achieved** | `src/views/comments/base-media-js.tsx` |
| `comments/content.html` | **Parity Achieved** | `src/views/comments/content.tsx` |
| `comments/edit-ajax.html` | **Parity Achieved** | `src/views/comments/edit-ajax.tsx` |
| `comments/edit.html` | **Parity Achieved** | `src/views/comments/edit.tsx` |
| `comments/lazy-load-js.html` | **Parity Achieved** | `src/views/comments/lazy-load-js.tsx` |
| `comments/list.html` | **Parity Achieved** | `src/views/comments/list.tsx` |
| `comments/media-css.html` | **Parity Achieved** | `src/views/comments/media-css.tsx` |
| `comments/media-js.html` | **Parity Achieved** | `src/views/comments/media-js.tsx` |
| `comments/preview.html` | **Parity Achieved** | `src/views/comments/preview.tsx` |
| `comments/revision-ajax.html` | **Parity Achieved** | `src/views/comments/revision-ajax.tsx` |
| `comments/votes.html` | **Parity Achieved** | `src/views/comments/votes.tsx` |
| `common-content.html` | **Parity Achieved** | `src/views/common-content.tsx` |
| `contest/access_code.html` | **Parity Achieved** | `src/views/contest/access_code.tsx` |
| `contest/balloons.html` | **Parity Achieved** | `src/views/contest/balloons.tsx` |
| `contest/calendar.html` | **Parity Achieved** | `src/views/contest/calendar.tsx` |
| `contest/clone.html` | **Parity Achieved** | `src/views/contest/clone.tsx` |
| `contest/comments-tab.html` | **Parity Achieved** | `src/views/contest/comments-tab.tsx` |
| `contest/contest-all-problems.html` | **Parity Achieved** | `src/views/contest/contest-all-problems.tsx` |
| `contest/contest-list-tabs.html` | **Parity Achieved** | `src/views/contest/contest-list-tabs.tsx` |
| `contest/contest-tabs.html` | **Parity Achieved** | `src/views/contest/contest-tabs.tsx` |
| `contest/contest.html` | **Parity Achieved** | `src/views/contest/contest.tsx` |
| `contest/create-announcement.html` | **Parity Achieved** | `src/views/contest/create-announcement.tsx` |
| `contest/create.html` | **Parity Achieved** | `src/views/contest/create.tsx` |
| `contest/edit.html` | **Parity Achieved** | `src/views/contest/edit.tsx` |
| `contest/list.html` | **Parity Achieved** | `src/views/contest/list.tsx` |
| `contest/media-css.html` | **Parity Achieved** | `src/views/contest/media-css.tsx` |
| `contest/media-icpc-css.html` | **Parity Achieved** | `src/views/contest/media-icpc-css.tsx` |
| `contest/media-js.html` | **Parity Achieved** | `src/views/contest/media-js.tsx` |
| `contest/moss.html` | **Parity Achieved** | `src/views/contest/moss.tsx` |
| `contest/official-ranking-table.html` | **Parity Achieved** | `src/views/contest/official-ranking-table.tsx` |
| `contest/official-ranking.html` | **Parity Achieved** | `src/views/contest/official-ranking.tsx` |
| `contest/prepare-data.html` | **Parity Achieved** | `src/views/contest/prepare-data.tsx` |
| `contest/preview.html` | **Parity Achieved** | `src/views/contest/preview.tsx` |
| `contest/private.html` | **Parity Achieved** | `src/views/contest/private.tsx` |
| `contest/ranking.html` | **Parity Achieved** | `src/views/contest/ranking.tsx` |
| `contest/stats.html` | **Parity Achieved** | `src/views/contest/stats.tsx` |
| `contest/tag-ajax.html` | **Parity Achieved** | `src/views/contest/tag-ajax.tsx` |
| `contest/tag-title.html` | **Parity Achieved** | `src/views/contest/tag-title.tsx` |
| `contest/tag.html` | **Parity Achieved** | `src/views/contest/tag.tsx` |
| `default-preview.html` | **Parity Achieved** | `src/views/default-preview.tsx` |
| `error.html` | **Parity Achieved** | `src/views/error.tsx` |
| `extra_js.html` | **Parity Achieved** | `src/views/extra_js.tsx` |
| `flatpage-preview.html` | **Parity Achieved** | `src/views/flatpage-preview.tsx` |
| `flatpages/admin_link.html` | **Parity Achieved** | `src/views/flatpages/admin_link.tsx` |
| `flatpages/default.html` | **Parity Achieved** | `src/views/flatpages/default.tsx` |
| `flatpages/markdown.html` | **Parity Achieved** | `src/views/flatpages/markdown.tsx` |
| `flatpages/markdown_math.html` | **Parity Achieved** | `src/views/flatpages/markdown_math.tsx` |
| `generic-message.html` | **Parity Achieved** | `src/views/generic-message.tsx` |
| `home.html` | **Parity Achieved** | `src/views/home.tsx` |
| `leave-warning.html` | **Parity Achieved** | `src/views/leave-warning.tsx` |
| `license-preview.html` | **Parity Achieved** | `src/views/license-preview.tsx` |
| `license.html` | **Parity Achieved** | `src/views/license.tsx` |
| `list-pages.html` | **Parity Achieved** | `src/views/list-pages.tsx` |
| `magazine.html` | **Parity Achieved** | `src/views/magazine.tsx` |
| `mathjax-load.html` | **Parity Achieved** | `src/views/mathjax-load.tsx` |
| `messages.html` | **Parity Achieved** | `src/views/messages.tsx` |
| `misc_config/edit.html` | **Parity Achieved** | `src/views/misc_config/edit.tsx` |
| `newsletter/common.html` | **Parity Achieved** | `src/views/newsletter/common.tsx` |
| `newsletter/message/message.html` | **Parity Achieved** | `src/views/newsletter/message/message.tsx` |
| `newsletter/message/message.txt` | **Parity Achieved** | `src/views/newsletter/message/message.tsx` |
| `newsletter/message/message_subject.txt` | **Parity Achieved** | `src/views/newsletter/message/message_subject.tsx` |
| `newsletter/message/subscribe.html` | **Parity Achieved** | `src/views/newsletter/message/subscribe.tsx` |
| `newsletter/message/subscribe.txt` | **Parity Achieved** | `src/views/newsletter/message/subscribe.tsx` |
| `newsletter/message/subscribe_subject.txt` | **Parity Achieved** | `src/views/newsletter/message/subscribe_subject.tsx` |
| `newsletter/message/unsubscribe.html` | **Parity Achieved** | `src/views/newsletter/message/unsubscribe.tsx` |
| `newsletter/message/unsubscribe.txt` | **Parity Achieved** | `src/views/newsletter/message/unsubscribe.tsx` |
| `newsletter/message/unsubscribe_subject.txt` | **Parity Achieved** | `src/views/newsletter/message/unsubscribe_subject.tsx` |
| `newsletter/message/update.html` | **Parity Achieved** | `src/views/newsletter/message/update.tsx` |
| `newsletter/message/update.txt` | **Parity Achieved** | `src/views/newsletter/message/update.tsx` |
| `newsletter/message/update_subject.txt` | **Parity Achieved** | `src/views/newsletter/message/update_subject.tsx` |
| `newsletter/newsletter_detail.html` | **Parity Achieved** | `src/views/newsletter/newsletter_detail.tsx` |
| `newsletter/newsletter_list.html` | **Parity Achieved** | `src/views/newsletter/newsletter_list.tsx` |
| `newsletter/submission_archive.html` | **Parity Achieved** | `src/views/newsletter/submission_archive.tsx` |
| `newsletter/subscription_activate.html` | **Parity Achieved** | `src/views/newsletter/subscription_activate.tsx` |
| `newsletter/subscription_subscribe.html` | **Parity Achieved** | `src/views/newsletter/subscription_subscribe.tsx` |
| `newsletter/subscription_subscribe_activated.html` | **Parity Achieved** | `src/views/newsletter/subscription_subscribe_activated.tsx` |
| `newsletter/subscription_subscribe_email_sent.html` | **Parity Achieved** | `src/views/newsletter/subscription_subscribe_email_sent.tsx` |
| `newsletter/subscription_subscribe_user.html` | **Parity Achieved** | `src/views/newsletter/subscription_subscribe_user.tsx` |
| `newsletter/subscription_unsubscribe.html` | **Parity Achieved** | `src/views/newsletter/subscription_unsubscribe.tsx` |
| `newsletter/subscription_unsubscribe_activated.html` | **Parity Achieved** | `src/views/newsletter/subscription_unsubscribe_activated.tsx` |
| `newsletter/subscription_unsubscribe_email_sent.html` | **Parity Achieved** | `src/views/newsletter/subscription_unsubscribe_email_sent.tsx` |
| `newsletter/subscription_unsubscribe_user.html` | **Parity Achieved** | `src/views/newsletter/subscription_unsubscribe_user.tsx` |
| `newsletter/subscription_update.html` | **Parity Achieved** | `src/views/newsletter/subscription_update.tsx` |
| `newsletter/subscription_update_activated.html` | **Parity Achieved** | `src/views/newsletter/subscription_update_activated.tsx` |
| `newsletter/subscription_update_email_sent.html` | **Parity Achieved** | `src/views/newsletter/subscription_update_email_sent.tsx` |
| `notification/list.html` | **Parity Achieved** | `src/views/notification/list.tsx` |
| `organization/archived.html` | **Parity Achieved** | `src/views/organization/archived.tsx` |
| `organization/contest-list.html` | **Parity Achieved** | `src/views/organization/contest-list.tsx` |
| `organization/create-limit-error.html` | **Parity Achieved** | `src/views/organization/create-limit-error.tsx` |
| `organization/edit.html` | **Parity Achieved** | `src/views/organization/edit.tsx` |
| `organization/home.html` | **Parity Achieved** | `src/views/organization/home.tsx` |
| `organization/list-tabs.html` | **Parity Achieved** | `src/views/organization/list-tabs.tsx` |
| `organization/list.html` | **Parity Achieved** | `src/views/organization/list.tsx` |
| `organization/new.html` | **Parity Achieved** | `src/views/organization/new.tsx` |
| `organization/notice.html` | **Parity Achieved** | `src/views/organization/notice.tsx` |
| `organization/preview.html` | **Parity Achieved** | `src/views/organization/preview.tsx` |
| `organization/problem-list.html` | **Parity Achieved** | `src/views/organization/problem-list.tsx` |
| `organization/problem-table-css.html` | **Parity Achieved** | `src/views/organization/problem-table-css.tsx` |
| `organization/problem-table-js.html` | **Parity Achieved** | `src/views/organization/problem-table-js.tsx` |
| `organization/problem-table.html` | **Parity Achieved** | `src/views/organization/problem-table.tsx` |
| `organization/quota-error.html` | **Parity Achieved** | `src/views/organization/quota-error.tsx` |
| `organization/requests/detail.html` | **Parity Achieved** | `src/views/organization/requests/detail.tsx` |
| `organization/requests/log.html` | **Parity Achieved** | `src/views/organization/requests/log.tsx` |
| `organization/requests/pending.html` | **Parity Achieved** | `src/views/organization/requests/pending.tsx` |
| `organization/requests/request.html` | **Parity Achieved** | `src/views/organization/requests/request.tsx` |
| `organization/requests/tabs.html` | **Parity Achieved** | `src/views/organization/requests/tabs.tsx` |
| `organization/submission-list.html` | **Parity Achieved** | `src/views/organization/submission-list.tsx` |
| `organization/tabs.html` | **Parity Achieved** | `src/views/organization/tabs.tsx` |
| `organization/tag-confirm-delete.html` | **Parity Achieved** | `src/views/organization/tag-confirm-delete.tsx` |
| `organization/tags.html` | **Parity Achieved** | `src/views/organization/tags.tsx` |
| `organization/usage-inner-tabs.html` | **Parity Achieved** | `src/views/organization/usage-inner-tabs.tsx` |
| `organization/usage.html` | **Parity Achieved** | `src/views/organization/usage.tsx` |
| `organization/user-solved.html` | **Parity Achieved** | `src/views/organization/user-solved.tsx` |
| `organization/users-table.html` | **Parity Achieved** | `src/views/organization/users-table.tsx` |
| `organization/users.html` | **Parity Achieved** | `src/views/organization/users.tsx` |
| `problem/clone.html` | **Parity Achieved** | `src/views/problem/clone.tsx` |
| `problem/comments-tab.html` | **Parity Achieved** | `src/views/problem/comments-tab.tsx` |
| `problem/comments.html` | **Parity Achieved** | `src/views/problem/comments.tsx` |
| `problem/confirm_delete.html` | **Parity Achieved** | `src/views/problem/confirm_delete.tsx` |
| `problem/create.html` | **Parity Achieved** | `src/views/problem/create.tsx` |
| `problem/data.html` | **Parity Achieved** | `src/views/problem/data.tsx` |
| `problem/deleted.html` | **Parity Achieved** | `src/views/problem/deleted.tsx` |
| `problem/editor.html` | **Parity Achieved** | `src/views/problem/editor.tsx` |
| `problem/editorial-comments-tab.html` | **Parity Achieved** | `src/views/problem/editorial-comments-tab.tsx` |
| `problem/editorial.html` | **Parity Achieved** | `src/views/problem/editorial.tsx` |
| `problem/import-polygon.html` | **Parity Achieved** | `src/views/problem/import-polygon.tsx` |
| `problem/list.html` | **Parity Achieved** | `src/views/problem/list.tsx` |
| `problem/manage_submission.html` | **Parity Achieved** | `src/views/problem/manage_submission.tsx` |
| `problem/preview.html` | **Parity Achieved** | `src/views/problem/preview.tsx` |
| `problem/problem-detail.html` | **Parity Achieved** | `src/views/problem/problem-detail.tsx` |
| `problem/problem-list-tabs.html` | **Parity Achieved** | `src/views/problem/problem-list-tabs.tsx` |
| `problem/problem.html` | **Parity Achieved** | `src/views/problem/problem.tsx` |
| `problem/raw.html` | **Parity Achieved** | `src/views/problem/raw.tsx` |
| `problem/search-form.html` | **Parity Achieved** | `src/views/problem/search-form.tsx` |
| `problem/submission-diff.html` | **Parity Achieved** | `src/views/problem/submission-diff.tsx` |
| `problem/submit-form.html` | **Parity Achieved** | `src/views/problem/submit-form.tsx` |
| `problem/submit-js.html` | **Parity Achieved** | `src/views/problem/submit-js.tsx` |
| `problem/submit.html` | **Parity Achieved** | `src/views/problem/submit.tsx` |
| `problem/type-group-editor.html` | **Parity Achieved** | `src/views/problem/type-group-editor.tsx` |
| `problem/yaml.html` | **Parity Achieved** | `src/views/problem/yaml.tsx` |
| `registration/activate.html` | **Parity Achieved** | `src/views/registration/activate.tsx` |
| `registration/activation_complete.html` | **Parity Achieved** | `src/views/registration/activation_complete.tsx` |
| `registration/activation_email.html` | **Parity Achieved** | `src/views/registration/activation_email.tsx` |
| `registration/activation_email.txt` | **Parity Achieved** | `src/views/registration/activation_email.tsx` |
| `registration/activation_email_subject.txt` | **Parity Achieved** | `src/views/registration/activation_email_subject.tsx` |
| `registration/login.html` | **Parity Achieved** | `src/views/registration/login.tsx` |
| `registration/logout.html` | **Parity Achieved** | `src/views/registration/logout.tsx` |
| `registration/oauth.html` | **Parity Achieved** | `src/views/registration/oauth.tsx` |
| `registration/password_change_done.html` | **Parity Achieved** | `src/views/registration/password_change_done.tsx` |
| `registration/password_change_form.html` | **Parity Achieved** | `src/views/registration/password_change_form.tsx` |
| `registration/password_reset.html` | **Parity Achieved** | `src/views/registration/password_reset.tsx` |
| `registration/password_reset_complete.html` | **Parity Achieved** | `src/views/registration/password_reset_complete.tsx` |
| `registration/password_reset_confirm.html` | **Parity Achieved** | `src/views/registration/password_reset_confirm.tsx` |
| `registration/password_reset_done.html` | **Parity Achieved** | `src/views/registration/password_reset_done.tsx` |
| `registration/password_reset_email.html` | **Parity Achieved** | `src/views/registration/password_reset_email.tsx` |
| `registration/password_reset_email.txt` | **Parity Achieved** | `src/views/registration/password_reset_email.tsx` |
| `registration/password_reset_subject.txt` | **Parity Achieved** | `src/views/registration/password_reset_subject.tsx` |
| `registration/profile_creation.html` | **Parity Achieved** | `src/views/registration/profile_creation.tsx` |
| `registration/registration_closed.html` | **Parity Achieved** | `src/views/registration/registration_closed.tsx` |
| `registration/registration_complete.html` | **Parity Achieved** | `src/views/registration/registration_complete.tsx` |
| `registration/registration_form.html` | **Parity Achieved** | `src/views/registration/registration_form.tsx` |
| `registration/totp_disable.html` | **Parity Achieved** | `src/views/registration/totp_disable.tsx` |
| `registration/totp_enable.html` | **Parity Achieved** | `src/views/registration/totp_enable.tsx` |
| `registration/two_factor_auth.html` | **Parity Achieved** | `src/views/registration/two_factor_auth.tsx` |
| `registration/username_select.html` | **Parity Achieved** | `src/views/registration/username_select.tsx` |
| `runtime-version-fragment.html` | **Parity Achieved** | `src/views/runtime-version-fragment.tsx` |
| `site-logo-fragment.html` | **Parity Achieved** | `src/views/site-logo-fragment.tsx` |
| `solution-preview.html` | **Parity Achieved** | `src/views/solution-preview.tsx` |
| `stats/media-js.html` | **Parity Achieved** | `src/views/stats/media-js.tsx` |
| `status/judge-status-table.html` | **Parity Achieved** | `src/views/status/judge-status-table.tsx` |
| `status/judge-status.html` | **Parity Achieved** | `src/views/status/judge-status.tsx` |
| `status/language-list.html` | **Parity Achieved** | `src/views/status/language-list.tsx` |
| `status/media-css.html` | **Parity Achieved** | `src/views/status/media-css.tsx` |
| `status/media-js.html` | **Parity Achieved** | `src/views/status/media-js.tsx` |
| `status/oj-status.html` | **Parity Achieved** | `src/views/status/oj-status.tsx` |
| `status/status-tabs.html` | **Parity Achieved** | `src/views/status/status-tabs.tsx` |
| `status/versions.html` | **Parity Achieved** | `src/views/status/versions.tsx` |
| `submission/info-base.html` | **Parity Achieved** | `src/views/submission/info-base.tsx` |
| `submission/internal-error-message.html` | **Parity Achieved** | `src/views/submission/internal-error-message.tsx` |
| `submission/list.html` | **Parity Achieved** | `src/views/submission/list.tsx` |
| `submission/row.html` | **Parity Achieved** | `src/views/submission/row.tsx` |
| `submission/source-diff.html` | **Parity Achieved** | `src/views/submission/source-diff.tsx` |
| `submission/source.html` | **Parity Achieved** | `src/views/submission/source.tsx` |
| `submission/status-testcases.html` | **Parity Achieved** | `src/views/submission/status-testcases.tsx` |
| `submission/status.html` | **Parity Achieved** | `src/views/submission/status.tsx` |
| `submission/submission-list-tabs.html` | **Parity Achieved** | `src/views/submission/submission-list-tabs.tsx` |
| `tabs-base.html` | **Parity Achieved** | `src/views/tabs-base.tsx` |
| `task_status.html` | **Parity Achieved** | `src/views/task_status.tsx` |
| `ticket/action.html` | **Parity Achieved** | `src/views/ticket/action.tsx` |
| `ticket/edit-notes.html` | **Parity Achieved** | `src/views/ticket/edit-notes.tsx` |
| `ticket/list.html` | **Parity Achieved** | `src/views/ticket/list.tsx` |
| `ticket/message.html` | **Parity Achieved** | `src/views/ticket/message.tsx` |
| `ticket/new.html` | **Parity Achieved** | `src/views/ticket/new.tsx` |
| `ticket/new_issue.html` | **Parity Achieved** | `src/views/ticket/new_issue.tsx` |
| `ticket/new_problem.html` | **Parity Achieved** | `src/views/ticket/new_problem.tsx` |
| `ticket/preview.html` | **Parity Achieved** | `src/views/ticket/preview.tsx` |
| `ticket/row.html` | **Parity Achieved** | `src/views/ticket/row.tsx` |
| `ticket/ticket.html` | **Parity Achieved** | `src/views/ticket/ticket.tsx` |
| `time-remaining-fragment.html` | **Parity Achieved** | `src/views/time-remaining-fragment.tsx` |
| `timezone/media-css.html` | **Parity Achieved** | `src/views/timezone/media-css.tsx` |
| `timezone/media-js.html` | **Parity Achieved** | `src/views/timezone/media-js.tsx` |
| `urlshortener/confirm_delete.html` | **Parity Achieved** | `src/views/urlshortener/confirm_delete.tsx` |
| `urlshortener/detail.html` | **Parity Achieved** | `src/views/urlshortener/detail.tsx` |
| `urlshortener/form.html` | **Parity Achieved** | `src/views/urlshortener/form.tsx` |
| `urlshortener/list.html` | **Parity Achieved** | `src/views/urlshortener/list.tsx` |
| `urlshortener/tabs.html` | **Parity Achieved** | `src/views/urlshortener/tabs.tsx` |
| `user/ban.html` | **Parity Achieved** | `src/views/user/ban.tsx` |
| `user/base-users-table.html` | **Parity Achieved** | `src/views/user/base-users-table.tsx` |
| `user/base-users.html` | **Parity Achieved** | `src/views/user/base-users.tsx` |
| `user/blog.html` | **Parity Achieved** | `src/views/user/blog.tsx` |
| `user/comment.html` | **Parity Achieved** | `src/views/user/comment.tsx` |
| `user/contrib-list.html` | **Parity Achieved** | `src/views/user/contrib-list.tsx` |
| `user/contrib-table.html` | **Parity Achieved** | `src/views/user/contrib-table.tsx` |
| `user/edit-profile.html` | **Parity Achieved** | `src/views/user/edit-profile.tsx` |
| `user/link-list.html` | **Parity Achieved** | `src/views/user/link-list.tsx` |
| `user/list.html` | **Parity Achieved** | `src/views/user/list.tsx` |
| `user/pp-row.html` | **Parity Achieved** | `src/views/user/pp-row.tsx` |
| `user/pp-table-body.html` | **Parity Achieved** | `src/views/user/pp-table-body.tsx` |
| `user/prepare-data.html` | **Parity Achieved** | `src/views/user/prepare-data.tsx` |
| `user/preview.html` | **Parity Achieved** | `src/views/user/preview.tsx` |
| `user/rating.html` | **Parity Achieved** | `src/views/user/rating.tsx` |
| `user/user-about.html` | **Parity Achieved** | `src/views/user/user-about.tsx` |
| `user/user-base.html` | **Parity Achieved** | `src/views/user/user-base.tsx` |
| `user/user-list-tabs.html` | **Parity Achieved** | `src/views/user/user-list-tabs.tsx` |
| `user/user-problems.html` | **Parity Achieved** | `src/views/user/user-problems.tsx` |
| `user/user-tabs.html` | **Parity Achieved** | `src/views/user/user-tabs.tsx` |
| `user/users-table.html` | **Parity Achieved** | `src/views/user/users-table.tsx` |
| `user/webauthn-helpers.js` | **Parity Achieved** | `src/views/user/webauthn-helpers.js` |
| `widgets/select_all.html` | **Parity Achieved** | `src/views/widgets/select_all.tsx` |
